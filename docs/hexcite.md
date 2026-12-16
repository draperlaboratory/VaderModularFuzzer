# HeXcite executor

`HexciteExecutor` is a drop-in replacement for `AFLForkserverExecutor` that implements the
HeXcite idea (Nagy et al., ACM CCS 2021, *Same Coverage, Less Bloat*): fuzz with a fast **oracle**
binary and use the slower, coverage-tracing **tracer** binary only when the oracle reaches a basic
block that no test case has reached before.

Both binaries are [ZAFL](https://git.zephyr-software.com/opensrc/zafl) rewrites of the same program:

| binary | built with | role |
|--------|------------|------|
| tracer | `zafl.sh in out -t tracerDir -u -Z <size>` | normal VMF target (`sutArgv`); block coverage |
| oracle | `zafl.sh in out -t oracleDir -f -Z <size>` | forkserver only; the first byte of every block is patched to `int3` |

`hexcite-mapper.py oracleDir tracerDir outMap mapLog` (from the HeXcite repository) writes the block
map that connects them. Use the **same** `-Z` for both rewrites and as `mapSize`.

## Configuration

`HexciteExecutor` takes every parameter `AFLForkserverExecutor` does (`sutArgv` is the *tracer*),
plus:

| parameter | meaning |
|-----------|---------|
| `oracleBinary` | the oracle (`oracleDir/c.out`). Never modified; a patched copy is made under the output directory |
| `blockMap` | the file written by `hexcite-mapper.py` |
| `mode` | `id` (default) or `trap`, see below |
| `trapLibrary` | `trap` mode: path of `libhexcite_trap.so` (default `<install>/lib/libhexcite_trap.so`) |

```yaml
vmfModules:
  controller:
      className: IterativeController
      children:
        - className: DirectoryBasedSeedGen
        - className: GeneticAlgorithmInputGenerator
        - className: HexciteExecutor      # instead of AFLForkserverExecutor
        - className: AFLFeedback
        ...
HexciteExecutor:
  sutArgv: ["tracerDir/c.out", "-dc", "@@"]
  mapSize: 65536
  memoryLimitInMB: 0          # ZAFL binaries map a large region
  mode: trap
  oracleBinary: oracleDir/c.out
  blockMap: outMap
```

## Modes

* **id** - an oracle SIGTRAP only says "something is new". The tracer re-runs the input and the blocks
  in its coverage map are restored in the oracle. Every block needs its own trace-map id, so `mapSize`
  must be at least the number of instrumented blocks (`#ATTRIBUTE num_bb_instrumented=` in
  `tracerDir/logs/zax.log`); the executor refuses a block map with shared ids. Blocks that run before the
  oracle's forkserver (constructors, the start of `main`) are found by bisection and left unpatched.
* **trap** - `libhexcite_trap.so`, preloaded into the oracle, handles the SIGTRAP: it restores the block
  in that process, logs the block's address in shared memory and lets the run finish. The executor
  restores the logged blocks and keeps the input whatever the tracer's map says. Blocks are identified by
  address, so shared ids are harmless. The oracle must not be a PIE.

Statistics are written to `<output>/hexcite/stats.txt`.

The core logic (block map parsing, ELF address translation, patching the oracle file) is in
`hexcite/HexciteBlockMap` and has no VMF dependencies.
