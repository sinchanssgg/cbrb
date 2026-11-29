# OMNeT++ model

The discrete-event model runs both CBRB variants using symbolic commitments
and shares. It measures modeled packet traffic and event latency under a
configurable link delay. Use the Rust benchmarks to measure cryptographic
operations.

## Build and run

With OMNeT++ 6.0.3 built and initialized, run the following commands from
this directory.

```sh
source /path/to/omnetpp/setenv
opp_makemake -f -u Cmdenv -o cbrb-sim
make MODE=release
./cbrb-sim -u Cmdenv -c Baseline
./cbrb-sim -u Cmdenv -c Digest
```

The `omnetpp.ini` scenarios include withholding, invalid shares, equivocation,
selective supply with and without relaying, a Byzantine reader, and flooding.
Set `*.n`, `*.t`, `*.c`, `*.messageLen`, and `*.node[*].readers` together to
sweep populations and workloads. Results appear in `results/`.
