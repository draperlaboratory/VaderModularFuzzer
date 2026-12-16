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
#include "HexciteExecutor.hpp"

#include <cstring>
#include <fstream>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#include "Logging.hpp"
#include "ModuleFactory.hpp"
#include "VmfUtil.hpp"

using namespace vmf;
REGISTER_MODULE(HexciteExecutor);

/**
 * The oracle: a second forkserver, configured from the same section as the tracer (same arguments,
 * map size, limits), but running the patched copy of the oracle binary. Subclassing is what gives
 * access to the base class' forkserver internals.
 */
class HexciteExecutor::Oracle : public AFLForkserverExecutor
{
public:
    Oracle(std::string name) : AFLForkserverExecutor(name) {}

    void configure(ConfigInterface& config)
    {
        defer_forkserver_start = true;
        testcase_file_name = "oracle_testcase_file";
        AFLForkserverExecutor::init(config);
    }

    /// Environment for the library that handles the oracle's interrupts (trap mode)
    void setTrapEnvironment(const std::string& library, int shmId, const std::string& pristine)
    {
        preload = library;
        hitsId = std::to_string(shmId);
        pristinePath = pristine;
    }

    /// Start the oracle's forkserver; retries a few times, since a start can fail for reasons that pass
    bool startOn(const std::string& path, unsigned attempts = 1)
    {
        sut_argv[0] = path;
        for (unsigned i = 0; i < attempts; i++)
        {
            if (startForkserver())
                return true;
            stop();
            if (i + 1 < attempts)
            {
                ++retries;
                LOG_WARNING << "HeXcite: the oracle did not start (errno " << errno << "), retrying";
                usleep(50000);
            }
        }
        return false;
    }
    unsigned retries = 0;

    /// Kill the forkserver and everything under it, and wait until the oracle file is free to be modified
    void stop()
    {
        if (forkserver_pid <= 0) return;
        const int pid = forkserver_pid;
        disconnectForkserver();
        waitpid(pid, nullptr, 0);
        forkserver_pid = 0;
        /* disconnectForkserver() leaves the fuzzer's ends of the control and status pipes open. They
           are replaced at every start; the oracle restarts often enough to run out of descriptors (and
           to hit the fixed descriptors 198/199 the forkserver protocol uses). */
        if (CTRL_PIPE_WR > 0) { close(CTRL_PIPE_WR); CTRL_PIPE_WR = 0; }
        if (STAT_PIPE_RD > 0) { close(STAT_PIPE_RD); STAT_PIPE_RD = 0; }
        shm_id = -1;
        trace_bits = nullptr;
    }

    void setTimeoutMs(int ms) { setTimeouts(ms); }

    void run(uint8_t* buf, int size) { runOnForkserver(buf, size); }
    int status() const { return sut_status; }
    int exitCode() const { return sut_exitcode; }
    unsigned timeUs() const { return time_taken; }
    bool isStatusCrashed() const { return sut_status == AFL_STATUS_CRASHED; }
    bool isStatusHung() const { return sut_status == AFL_STATUS_HUNG; }
    bool diedOfSigtrap() const { return sut_status == AFL_STATUS_CRASHED && WIFSIGNALED(sut_exitcode) && WTERMSIG(sut_exitcode) == SIGTRAP; }

protected:
    /// Runs in the forked child, just before the oracle's forkserver is executed
    virtual void initSUTEnv()
    {
        AFLForkserverExecutor::initSUTEnv();
        if (!preload.empty())
        {
            const char* old = getenv("LD_PRELOAD");
            std::string both = old ? preload + ":" + old : preload;
            setenv("LD_PRELOAD", both.c_str(), OVERWRITE);
            setenv("AFL_HEXCITE_TRAP_HITS", hitsId.c_str(), OVERWRITE);
            setenv("AFL_HEXCITE_TRAP_ORIG", pristinePath.c_str(), OVERWRITE);
        }
    }

private:
    std::string preload, hitsId, pristinePath;
};

Module* HexciteExecutor::build(std::string name)
{
    return new HexciteExecutor(name);
}

HexciteExecutor::HexciteExecutor(std::string name) : AFLForkserverExecutor(name) {}

HexciteExecutor::~HexciteExecutor()
{
    writeStats(true);
    if (oracle) oracle->stop();
    if (hits)
    {
        shmdt(hits);
        shmctl(hits_shmid, IPC_RMID, nullptr);
    }
}

void HexciteExecutor::init(ConfigInterface& config)
{
    const std::string name = getModuleName();
    const std::string mode = config.getStringParam(name, "mode", "id");
    if (mode != "id" && mode != "trap")
        throw RuntimeException("HexciteExecutor: mode must be 'id' or 'trap'", RuntimeException::CONFIGURATION_ERROR);
    trap_mode = (mode == "trap");

    const std::string oracleBinary = config.getStringParam(name, "oracleBinary");
    const std::string blockMap = config.getStringParam(name, "blockMap");

    if (trap_mode)
    {
        char self[4096];
        ssize_t l = readlink("/proc/self/exe", self, sizeof(self) - 1);
        std::string dir = ".";
        if (l > 0) { self[l] = 0; dir = std::string(self); dir = dir.substr(0, dir.rfind('/')); }
        trap_library = config.getStringParam(name, "trapLibrary", dir + "/../lib/libhexcite_trap.so");
        if (access(trap_library.c_str(), R_OK) != 0)
            throw RuntimeException(("HexciteExecutor: cannot read the trap library '" + trap_library +
                                   "' (set trapLibrary)").c_str(), RuntimeException::CONFIGURATION_ERROR);
    }

    /* The tracer: this module itself */
    AFLForkserverExecutor::init(config);

    /* The oracle */
    try
    {
        blocks.load(blockMap, oracleBinary, trap_mode);
        const std::string dir = config.getOutputDir() + "/hexcite";
        VmfUtil::createDirectory(dir.c_str());
        oracle_working_path = dir + "/oracle";
        stats_path = dir + "/stats.txt";
        blocks.createWorkingCopy(oracle_working_path);
    }
    catch (const std::runtime_error& e)
    {
        throw RuntimeException(e.what(), RuntimeException::CONFIGURATION_ERROR);
    }

    oracle.reset(new Oracle(name));
    oracle->configure(config);

    if (trap_mode)
    {
        hits_shmid = shmget(IPC_PRIVATE, sizeof(struct hexcite_hits), IPC_CREAT | IPC_EXCL | 0600);
        if (hits_shmid < 0)
            throw RuntimeException("HexciteExecutor: shmget failed", RuntimeException::UNEXPECTED_ERROR);
        hits = static_cast<struct hexcite_hits*>(shmat(hits_shmid, nullptr, 0));
        if (hits == reinterpret_cast<void*>(-1))
            throw RuntimeException("HexciteExecutor: shmat failed", RuntimeException::UNEXPECTED_ERROR);
        is_pending.assign(blocks.size(), 0);
        oracle->setTrapEnvironment(trap_library, hits_shmid, oracleBinary);
    }

    LOG_INFO << "HeXcite: " << blocks.size() << " blocks patched in the oracle, " << (trap_mode ? "trap" : "id") << " mode";
}

/* ---- the oracle's life ------------------------------------------------ */

void HexciteExecutor::stopOracle()
{
    const uint64_t t0 = VmfUtil::getCurTime();
    oracle->stop();
    stop_us += VmfUtil::getCurTime() - t0;
    oracle_up = false;
}

/// Does the oracle, as currently patched, get as far as its forkserver handshake?
bool HexciteExecutor::probeOracle()
{
    const bool ok = oracle->startOn(oracle_working_path);
    oracle->stop();
    return ok;
}

/* Code that runs before the oracle's forkserver is up (constructors, the start of main) cannot be
 * allowed to trap: the oracle would die before its handshake, and the tracer can never report those
 * blocks (the map is cleared before every run). Find them by bisecting the patched set. Id mode
 * only: in trap mode the preload library handles such traps. */
void HexciteExecutor::bisectStartup(const std::vector<int>& ids)
{
    if (ids.empty()) return;
    blocks.setPatchedExactly(ids);
    if (probeOracle()) return;
    if (ids.size() == 1)
    {
        blocks.restore(ids);
        ++startup_blocks;
        return;
    }
    const std::vector<int> first(ids.begin(), ids.begin() + ids.size() / 2);
    const std::vector<int> second(ids.begin() + ids.size() / 2, ids.end());
    bisectStartup(first);
    bisectStartup(second);
}

void HexciteExecutor::findStartupBlocks()
{
    std::vector<int> candidates;
    for (size_t i = 0; i < blocks.size(); i++)
        if (!blocks.block(i).restored) candidates.push_back((int)i);

    blocks.setPatchedExactly({});
    if (!probeOracle())
        throw RuntimeException("HexciteExecutor: the oracle does not reach its forkserver even with no blocks patched; "
                               "it must be a zafl.sh -f build", RuntimeException::UNEXPECTED_ERROR);

    bisectStartup(candidates);
    blocks.setPatchedExactly(candidates);
    if (startup_blocks)
    {
        LOG_INFO << "HeXcite: " << startup_blocks << " blocks run before the oracle's forkserver and stay unpatched";
    }
}

void HexciteExecutor::startOracle()
{
    if (!trap_mode && !startup_checked)
    {
        startup_checked = true;
        findStartupBlocks();
    }

    for (int tries = 0; tries < 16; tries++)
    {
        const uint64_t t0 = VmfUtil::getCurTime();
        const bool started = oracle->startOn(oracle_working_path, 5);
        start_us += VmfUtil::getCurTime() - t0;
        if (!started)
            throw RuntimeException("HexciteExecutor: failed to start the oracle", RuntimeException::UNEXPECTED_ERROR);
        oracle_up = true;
        if (!trap_mode) return;

        /* Trap mode: blocks reached before the handshake were logged by the forkserver itself.
           Restore them and start again until a start is quiet. */
        collectHits();
        if (pending.empty()) return;
        restorePending();
    }
}

/* ---- trap mode bookkeeping --------------------------------------------- */

/// Mark the blocks the oracle logged since the last call as pending
void HexciteExecutor::collectHits()
{
    uint32_t count = __atomic_load_n(&hits->count, __ATOMIC_ACQUIRE);
    if (count > HEXCITE_HITS_CAP) count = HEXCITE_HITS_CAP;

    for (; hits_consumed < count; hits_consumed++)
    {
        const uint64_t va = __atomic_load_n(&hits->addr[hits_consumed], __ATOMIC_ACQUIRE);
        if (!va) continue;   // the process died before it stored the address
        const int idx = blocks.findByAddress(va);
        if (idx < 0) { ++trap_stray; continue; }
        if (!blocks.block(idx).restored && !is_pending[idx])
        {
            is_pending[idx] = 1;
            pending.push_back(idx);
        }
    }
}

/// Restore the pending blocks in the oracle file (this stops the oracle)
void HexciteExecutor::restorePending()
{
    if (pending.empty()) return;
    stopOracle();
    const uint64_t t0 = VmfUtil::getCurTime();
    blocks.restore(pending);
    restore_us += VmfUtil::getCurTime() - t0;
    for (int i : pending) is_pending[i] = 0;
    trap_hits += pending.size();
    pending.clear();
    ++oracle_restarts;
}

/// Id mode: restore every block the tracer just reported as covered
void HexciteExecutor::restoreCoveredBlocks()
{
    std::vector<int> covered;
    for (unsigned i = 1; i < map_size && i <= blocks.maxId(); i++)
    {
        if (trace_bits[i] == 0) continue;
        const int idx = blocks.findById(i);
        if (idx >= 0 && !blocks.block(idx).restored) covered.push_back(idx);
    }
    if (covered.empty()) return;
    stopOracle();
    blocks.restore(covered);
    ++oracle_restarts;
}

/* ---- running a test case ------------------------------------------------ */

void HexciteExecutor::forceNewCoverage(StorageModule& storage, StorageEntry* entry)
{
    entry->addTag(has_new_coverage_tag);
    entry->setValue(coverage_count_key, cov_util.countBytes(trace_bits, map_size));
    if (coverage_only_trace && !always_write_trace)
        writeOrOverwriteTraceBits(storage, entry);
}

void HexciteExecutor::runTestCase(StorageModule& storage, StorageEntry* entry)
{
    const int size = entry->getBufferSize(test_case_key);
    uint8_t* buffer = reinterpret_cast<uint8_t*>(entry->getBufferPointer(test_case_key));

    checkTimeout(storage);
    if (!oracle_timeouts_set)
    {
        oracle->setTimeoutMs(timeout_short);
        oracle_timeouts_set = true;
    }
    if (!oracle_up) startOracle();

    oracle->run(buffer, size);
    ++oracle_execs;
    oracle_time_us += oracle->timeUs();
    if (oracle->isStatusHung()) ++oracle_hung;

    size_t newBlocks = 0;
    if (trap_mode)
    {
        collectHits();
        newBlocks = pending.size();
        if (oracle->diedOfSigtrap()) ++trap_unhandled;
    }
    const bool sigtrap = !trap_mode && oracle->diedOfSigtrap();
    if (sigtrap) ++sigtrap_deaths;

    if (!oracle->isStatusCrashed() && newBlocks == 0)
    {
        /* Nothing new and nothing wrong: this is the whole execution */
        sut_status = oracle->status();
        sut_exitcode = oracle->exitCode();
        time_taken = oracle->timeUs();
        memset(trace_bits, 0, map_size);
        handleStatus(storage, entry);
        ++oracle_only;
        writeStats(false);
        return;
    }

    /* The oracle found something new or died: the tracer decides what it means */
    if (newBlocks) ++new_block_runs;
    AFLForkserverExecutor::runTestCase(storage, entry);
    ++tracer_execs;
    tracer_time_us += time_taken;

    if (trap_mode)
    {
        if (newBlocks && !entry->hasTag(has_new_coverage_tag))
            forceNewCoverage(storage, entry);
        restorePending();
    }
    else
    {
        if (entry->hasTag(has_new_coverage_tag))
        {
            restoreCoveredBlocks();
        }
        else if (sigtrap)
        {
            ++wasted_tracer_runs;
        }
    }
    writeStats(false);
}

void HexciteExecutor::writeStats(bool force)
{
    const uint64_t now = VmfUtil::getCurTime();
    if (!force && now - last_stats_time < 5000000) return;
    last_stats_time = now;
    if (stats_path.empty()) return;

    std::ofstream f(stats_path, std::ios::trunc);
    f << "hexcite_mode      : " << (trap_mode ? "trap" : "id") << "\n"
      << "hexcite_blocks    : " << blocks.size() << "\n"
      << "hexcite_restored  : " << blocks.numRestored() << "\n"
      << "hexcite_startup   : " << startup_blocks << "\n"
      << "oracle_execs      : " << oracle_execs << "\n"
      << "oracle_only_execs : " << oracle_only << "\n"
      << "tracer_execs      : " << tracer_execs << "\n"
      << "new_block_runs    : " << new_block_runs << "\n"
      << "sigtrap_deaths    : " << sigtrap_deaths << "\n"
      << "trace_nnbits      : " << wasted_tracer_runs << "\n"
      << "oracle_restarts   : " << oracle_restarts << "\n"
      << "trap_hits         : " << trap_hits << "\n"
      << "trap_stray        : " << trap_stray << "\n"
      << "trap_unhandled    : " << trap_unhandled << "\n"
      << "start_us          : " << start_us << "\n"
      << "stop_us           : " << stop_us << "\n"
      << "restore_us        : " << restore_us << "\n"
      << "start_retries     : " << (oracle ? oracle->retries : 0) << "\n"
      << "oracle_hung       : " << oracle_hung << "\n"
      << "oracle_time_us    : " << oracle_time_us << "\n"
      << "tracer_time_us    : " << tracer_time_us << "\n";
}
