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
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vmf
{

/**
 * @brief The blocks of a HeXcite oracle binary: where each one is, what the interrupt byte(s)
 * are, and the working copy of the oracle in which they are patched or restored.
 *
 * Has no VMF dependencies, so it can be reused by other fuzzer front-ends.
 *
 * Input is the block map written by hexcite-mapper.py, one block per line:
 * TRACE_ID, BLOCK_ADDR, MOD_ADDR, MOD_LEN, MOD_BYTES.  Blocks are identified by their index in
 * the order they were read.
 */
class HexciteBlockMap
{
public:
    static const unsigned MAX_MOD_BYTES = 8;

    struct Block
    {
        uint32_t id;          ///< trace-map id (the id mode's key)
        uint64_t va;          ///< address patched in the oracle
        int64_t  offset;      ///< where that is in the oracle file
        uint8_t  len;         ///< bytes patched
        uint8_t  bytes[MAX_MOD_BYTES];  ///< the patch
        bool     restored;    ///< the original bytes are back for good
    };

    /**
     * @brief Read the block map and the oracle's program headers. Throws std::runtime_error.
     * @param sharedIdsAllowed if false, two blocks with the same trace-map id are an error: id mode
     * could not tell them apart.
     */
    void load(const std::string& blockMapPath, const std::string& pristineOracle, bool sharedIdsAllowed);

    /// Copy the pristine oracle to workingPath and write the interrupt into every block.
    void createWorkingCopy(const std::string& workingPath);

    size_t size() const { return blocks.size(); }
    const Block& block(size_t i) const { return blocks[i]; }
    size_t numRestored() const { return restoredCount; }

    /// Index of the block patched at this address, or -1.
    int findByAddress(uint64_t va) const;
    /// Index of the block that has this trace-map id (id mode; ids are unique then), or -1.
    int findById(uint32_t id) const { return id < byId.size() ? byId[id] : -1; }
    /// Highest trace-map id in the map.
    uint32_t maxId() const { return byId.empty() ? 0 : (uint32_t)byId.size() - 1; }

    /// Put the original bytes of these blocks back. The oracle must not be running.
    void restore(const std::vector<int>& indexes);
    /// Make the file hold an interrupt exactly in the listed blocks (among those not restored), the original bytes elsewhere.
    void setPatchedExactly(const std::vector<int>& indexes);

private:
    std::vector<Block> blocks;
    std::vector<std::pair<uint64_t,int>> sortedByAddress;
    std::vector<int> byId;
    std::vector<bool> currentlyPatched;
    std::string pristinePath;
    std::string workingPath;
    size_t restoredCount = 0;

    int openWorking() const;
    void writeBlock(int fd, int pristineFd, size_t i, bool patched);
};

} // namespace vmf
