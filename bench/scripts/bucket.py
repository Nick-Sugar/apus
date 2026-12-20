"""perf report --sort sym の自己時間を、暗号・錠・quinn-proto・apus などに束ねる。

profile.sh から使う。分類は記号名の正規表現で、上から先に当たったものに入れる。
"""
import sys, re, collections
rules = [
 ("crypto", r"aes|gcm|ghash|chacha|poly1305|ring_core|ring::aead|_x86_64_AES|aesni"),
 ("lock", r"futex|mutex|Mutex|parking_lot|lock_slow|lock_contended|raw_spin|__lll|pthread_mutex|lock\("),
 ("kernel_net", r"udp|ip_|__dev_|net_rx|skb|sock_|sendmsg|recvmsg|__sys_|do_syscall|entry_SYSCALL|loopback|nf_|tcp|__netif|napi|syscall"),
 ("memcpy", r"memcpy|memmove|copy_user|rep_movs|copy_to_iter|copy_from_iter"),
 ("alloc", r"malloc|free|realloc|cfree|_int_|alloc::"),
 ("apus", r"apus::"),
 ("quinn_proto", r"quinn_proto"),
 ("quinn", r"quinn::|quinn_udp"),
 ("tokio", r"tokio::"),
]
tot = collections.Counter()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r"\s*([\d.]+)%\s+(.*)", line)
    if not m: continue
    pct, sym = float(m.group(1)), m.group(2)
    for k, r in rules:
        if re.search(r, sym): tot[k] += pct; break
    else: tot["other"] += pct
for k, v in tot.most_common(): print(f"{k:12s} {v:5.1f}%")
