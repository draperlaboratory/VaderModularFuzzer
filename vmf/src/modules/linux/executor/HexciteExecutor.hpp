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

#include <memory>
#include <string>
#include <vector>

#include "AFLForkserverExecutor.hpp"
#include "hexcite/HexciteBlockMap.hpp"
#include "hexcite/hexcite-hits.h"

namespace vmf
{

/**
 * @brief HeXcite executor: fuzz with a fast "oracle" binary and use a slower coverage-tracing
 * "tracer" binary only when the oracle reaches a basic block no test case has reached before.
 *
 * Both are ZAFL rewrites of the same program (see docs/hexcite.md). The tracer is this module's
 * own AFLForkserverExecutor (sutArgv); the oracle is a second forkserver running a copy of
 * `oracleBinary` in which the first instruction of every basic block is an interrupt.
 *
 * Two modes (parameter `mode`):
 *  - id: an oracle SIGTRAP means "something is new"; the tracer re-runs the input and the blocks
 *    in its coverage map are restored in the oracle. Needs one trace-map id per block.
 *  - trap: libhexcite_trap.so, preloaded into the oracle, handles the SIGTRAP, reports the
 *    block's address and lets the run finish. Blocks are identified by address, so shared
 *    trace-map ids do not matter.
 */
class HexciteExecutor : public AFLForkserverExecutor
{
public:
    virtual void init(ConfigInterface& config);
    virtual void runTestCase(StorageModule& storage, StorageEntry* entry);
    static Module* build(std::string name);

    HexciteExecutor(std::string name);
    virtual ~HexciteExecutor();

private:
    class Oracle;
    std::unique_ptr<Oracle> oracle;
    HexciteBlockMap blocks;

    bool trap_mode = false;
    bool oracle_up = false;
    bool oracle_timeouts_set = false;
    bool startup_checked = false;
    std::string oracle_working_path;
    std::string stats_path;
    std::string trap_library;

    /* trap mode: block hits logged by the oracle's preload library */
    struct hexcite_hits* hits = nullptr;
    int hits_shmid = -1;
    uint32_t hits_consumed = 0;
    std::vector<int> pending;
    std::vector<char> is_pending;

    /* statistics */
    uint64_t oracle_execs = 0, oracle_only = 0, tracer_execs = 0, new_block_runs = 0;
    uint64_t sigtrap_deaths = 0, wasted_tracer_runs = 0, oracle_restarts = 0, startup_blocks = 0;
    uint64_t trap_hits = 0, trap_stray = 0, trap_unhandled = 0;
    uint64_t start_us = 0, stop_us = 0, restore_us = 0;
    uint64_t oracle_hung = 0, oracle_time_us = 0, tracer_time_us = 0;
    uint64_t last_stats_time = 0;

    void startOracle();
    void stopOracle();
    bool probeOracle();
    void bisectStartup(const std::vector<int>& ids);
    void findStartupBlocks();
    void collectHits();
    void restorePending();
    void restoreCoveredBlocks();
    void forceNewCoverage(StorageModule& storage, StorageEntry* entry);
    void writeStats(bool force);
};

} // namespace vmf
