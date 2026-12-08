# Dependent worktree startup benchmark

`brigade run batch` ran one prerequisite and seven dependent worktree tasks
through a single worker seat. Each sample used a new Git repository and worktree
cache. The repository held 1,200 generated source files plus the roster and
ignore file. All eight stub workers returned success, and Git registered all
eight task checkouts by the end of every sample.

The timer started immediately before the CLI call and stopped at the first stub
worker invocation. The fixture was committed before the timer started. The
benchmark counted registered task checkouts at the first worker and checked the
complete batch result after timing. The parent created eight checkouts before
the first worker. The changed code created one.

## Reproduce

Run from the branch containing this report. The measured parent was
`b10cff7e97cb1ac9a3d9d5ae3326095b2b8779ae`. The measured implementation blobs
were `d4ddcabd38dc06dd25796509bf2f406311288dc5` for
`run_batch_execute.py` and `77d815f7fb75d84f5788b0cc71e19d01d4b50f2b` for
`run_batch_workspace.py`. The environment was Linux x86-64 on ext4, with Python
3.12.3 and Git 2.43.0. One warm-up per variant was followed by six alternating
parent and head pairs.

```bash
set -euo pipefail
bench_stage=$(mktemp -d)
trap 'rm -rf -- "$bench_stage"' EXIT
git archive b10cff7e97cb1ac9a3d9d5ae3326095b2b8779ae src | tar -x -C "$bench_stage"
bench_script="$PWD/benchmarks/dependent-batch-worktrees/measure.py"
PYTHONPATH="$bench_stage/src" .venv/bin/python "$bench_script" >/dev/null
PYTHONPATH="$PWD/src" .venv/bin/python "$bench_script" >/dev/null
printf 'variant,first_worker_ns,checkouts_at_first_worker,workers_launched,fixture_head\n'
for sample in 1 2 3 4 5 6; do
  result=$(PYTHONPATH="$bench_stage/src" .venv/bin/python "$bench_script")
  printf '%s,%s\n' parent "$result"
  result=$(PYTHONPATH="$PWD/src" .venv/bin/python "$bench_script")
  printf '%s,%s\n' head "$result"
done
```

## Raw samples

```csv
variant,first_worker_ns,checkouts_at_first_worker,workers_launched,fixture_head
parent,1754324776,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,817119676,1,8,6596c4deee1267b705cb35230b084783b54d46bb
parent,1592495324,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,895680405,1,8,6596c4deee1267b705cb35230b084783b54d46bb
parent,1716718016,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,910382376,1,8,6596c4deee1267b705cb35230b084783b54d46bb
parent,1594318944,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,863565229,1,8,6596c4deee1267b705cb35230b084783b54d46bb
parent,1599438357,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,2243551958,1,8,6596c4deee1267b705cb35230b084783b54d46bb
parent,1546881262,8,8,6596c4deee1267b705cb35230b084783b54d46bb
head,919731836,1,8,6596c4deee1267b705cb35230b084783b54d46bb
```

## Results

| Variant | Median (ms) | Range (ms) | Checkouts at first worker |
| --- | ---: | ---: | ---: |
| Parent | 1596.88 | 1546.88 to 1754.32 | 8 |
| Head | 903.03 | 817.12 to 2243.55 | 1 |

Median time to the first worker fell by 43.5%. The head was faster in five of six paired runs. The 2,243.55 ms head
sample remains in the table and median. This benchmark measures local startup
with one fixture and stub workers. It excludes model latency and makes no
estimate of total batch runtime.
