/* =============================================================================
 * Vader Modular Fuzzer (VMF)
 * Copyright (c) 2021-2026 The Charles Stark Draper Laboratory, Inc.
 * <vmf@draper.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 (only) as 
 * published by the Free Software Foundation.
 *  
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *  
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 *  
 * @license GPL-2.0-only <https://spdx.org/licenses/GPL-2.0-only.html>
 * ===========================================================================*/
#include "HexciteBlockMap.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

using namespace vmf;

namespace
{
struct Segment { uint64_t vaddr, filesz, offset; };

std::vector<Segment> readSegments(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    Elf64_Ehdr eh;
    if (!f.read(reinterpret_cast<char*>(&eh), sizeof(eh)) || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_phnum == 0)
        throw std::runtime_error("HeXcite: '" + path + "' is not a 64-bit ELF executable");
    if (eh.e_type != ET_EXEC)
        throw std::runtime_error("HeXcite: '" + path + "' must not be a PIE (the block map holds link-time addresses)");

    std::vector<Elf64_Phdr> ph(eh.e_phnum);
    f.seekg(eh.e_phoff);
    if (!f.read(reinterpret_cast<char*>(ph.data()), sizeof(Elf64_Phdr) * ph.size()))
        throw std::runtime_error("HeXcite: cannot read the program headers of '" + path + "'");

    std::vector<Segment> segs;
    for (auto& p : ph)
        if (p.p_type == PT_LOAD)
            segs.push_back({p.p_vaddr, p.p_filesz, p.p_offset});
    return segs;
}

int64_t toOffset(const std::vector<Segment>& segs, uint64_t va)
{
    for (auto& s : segs)
        if (va >= s.vaddr && va < s.vaddr + s.filesz)
            return (int64_t)(s.offset + (va - s.vaddr));
    return -1;
}
}

void HexciteBlockMap::load(const std::string& blockMapPath, const std::string& pristineOracle, bool sharedIdsAllowed)
{
    pristinePath = pristineOracle;
    const auto segs = readSegments(pristineOracle);

    std::ifstream in(blockMapPath);
    if (!in)
        throw std::runtime_error("HeXcite: cannot open the block map '" + blockMapPath + "'");

    std::string line;
    size_t skipped = 0, shared = 0;
    while (std::getline(in, line))
    {
        if (line.empty() || line[0] == '#')
            continue;

        unsigned id = 0, len = 0;
        unsigned long long blockAddr = 0, modAddr = 0;
        char bytes[256];
        if (sscanf(line.c_str(), "%u, %llx, %llx, %u, %255[^\n]", &id, &blockAddr, &modAddr, &len, bytes) != 5)
            continue;

        Block b;
        b.id = id;
        b.va = modAddr;
        b.offset = toOffset(segs, modAddr);
        b.len = (uint8_t)len;
        b.restored = false;
        if (b.offset < 0 || len == 0 || len > MAX_MOD_BYTES) { ++skipped; continue; }

        std::istringstream tok(bytes);
        std::string t;
        unsigned n = 0;
        while (n < len && tok >> t)
            b.bytes[n++] = (uint8_t)strtol(t.c_str(), nullptr, 16);
        if (n != len) { ++skipped; continue; }

        blocks.push_back(b);
    }

    if (blocks.empty())
        throw std::runtime_error("HeXcite: no usable blocks in '" + blockMapPath + "'");

    uint32_t top = 0;
    for (auto& b : blocks) top = std::max(top, b.id);
    byId.assign(top + 1, -1);
    for (size_t i = 0; i < blocks.size(); i++)
    {
        if (byId[blocks[i].id] >= 0) ++shared;
        byId[blocks[i].id] = (int)i;
        sortedByAddress.push_back({blocks[i].va, (int)i});
    }
    std::sort(sortedByAddress.begin(), sortedByAddress.end());

    if (shared && !sharedIdsAllowed)
        throw std::runtime_error("HeXcite: " + std::to_string(shared) + " blocks in '" + blockMapPath +
            "' share a trace-map id with another block, so id mode would patch the wrong blocks. "
            "Rewrite with a larger zafl.sh -Z (and mapSize), or use mode: trap.");

    (void)skipped;
}

int HexciteBlockMap::findByAddress(uint64_t va) const
{
    auto it = std::lower_bound(sortedByAddress.begin(), sortedByAddress.end(), std::make_pair(va, -1));
    return (it != sortedByAddress.end() && it->first == va) ? it->second : -1;
}

int HexciteBlockMap::openWorking() const
{
    // The file cannot be opened for writing while a process is still executing it.
    for (int i = 0; i < 10000; i++)
    {
        int fd = open(workingPath.c_str(), O_RDWR);
        if (fd >= 0) return fd;
        if (errno != ETXTBSY) break;
        usleep(1000);
    }
    throw std::runtime_error("HeXcite: cannot open '" + workingPath + "' for writing: " + strerror(errno));
}

void HexciteBlockMap::writeBlock(int fd, int pristineFd, size_t i, bool patched)
{
    const Block& b = blocks[i];
    uint8_t buf[MAX_MOD_BYTES];
    if (patched)
        memcpy(buf, b.bytes, b.len);
    else if (pread(pristineFd, buf, b.len, b.offset) != (ssize_t)b.len)
        throw std::runtime_error("HeXcite: cannot read the original bytes of a block");
    if (pwrite(fd, buf, b.len, b.offset) != (ssize_t)b.len)
        throw std::runtime_error("HeXcite: cannot write a block into '" + workingPath + "'");
    currentlyPatched[i] = patched;
}

void HexciteBlockMap::createWorkingCopy(const std::string& path)
{
    workingPath = path;
    {
        std::ifstream src(pristinePath, std::ios::binary);
        unlink(path.c_str());
        std::ofstream dst(path, std::ios::binary);
        dst << src.rdbuf();
        if (!dst) throw std::runtime_error("HeXcite: cannot create '" + path + "'");
    }
    chmod(path.c_str(), 0755);

    currentlyPatched.assign(blocks.size(), false);
    int fd = openWorking();
    int pfd = open(pristinePath.c_str(), O_RDONLY);
    for (size_t i = 0; i < blocks.size(); i++)
        writeBlock(fd, pfd, i, true);
    close(pfd);
    close(fd);
}

void HexciteBlockMap::restore(const std::vector<int>& idx)
{
    if (idx.empty()) return;
    int fd = openWorking();
    int pfd = open(pristinePath.c_str(), O_RDONLY);
    for (int i : idx)
    {
        if (blocks[i].restored) continue;
        writeBlock(fd, pfd, i, false);
        blocks[i].restored = true;
        ++restoredCount;
    }
    close(pfd);
    close(fd);
}

void HexciteBlockMap::setPatchedExactly(const std::vector<int>& idx)
{
    std::vector<bool> want(blocks.size(), false);
    for (int i : idx) want[i] = true;
    int fd = openWorking();
    int pfd = open(pristinePath.c_str(), O_RDONLY);
    for (size_t i = 0; i < blocks.size(); i++)
    {
        if (blocks[i].restored) continue;
        if (want[i] != currentlyPatched[i])
            writeBlock(fd, pfd, i, want[i]);
    }
    close(pfd);
    close(fd);
}
