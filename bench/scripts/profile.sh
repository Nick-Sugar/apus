#!/bin/sh
# 1 つの負荷を apus と quinn で回し、CPU の使い道を分けて見せる。DinD の `dev` で:
#
#   sh bench/scripts/profile.sh small      # bulk・small・datagram
#
# - user と sys: `time` で取る。`dev` は perf_event_paranoid=2 でカーネルの標本が
#   取れないので、システムコール (sendmsg・recvmsg・futex) の重さは sys で見る。
# - user の内訳: apus 側だけ perf で取り、暗号・錠・quinn-proto・apus などに分ける。
#   クライアントとサーバが同じプロセスにいるので、両端の合計。
set -eu
workload=${1:-small}
cd /work/bench
cargo build --release -q
bin=${CARGO_TARGET_DIR:-target}/release/apus-bench

for side in apus quinn; do
    printf '== %s %s\n' "$side" "$workload"
    BENCH_SIDE=$side BENCH_WORKLOAD=$workload bash -c "time $bin 1" 2>&1 | grep -Ev '^$|^-- round'
done

data=/tmp/apus-$workload.perf
BENCH_SIDE=apus BENCH_WORKLOAD=$workload perf record -q -F 4999 -g -o "$data" "$bin" 1 >/dev/null 2>&1
printf '== apus %s: user time by bucket\n' "$workload"
perf report -i "$data" --no-children --sort sym --stdio -g none 2>/dev/null \
    | grep -v '^#' | python3 -I scripts/bucket.py /dev/stdin
