# afhamx-proxy-checker

Proxy health, latency percentile, TLS verification, and sticky-session tester for HTTP, HTTPS, and SOCKS5 proxies. Zero external dependencies (Python 3.10+ standard library).

## Features

- **Success rate & latency percentiles**: Reports `avg`, `p50`, `p90`, `p99`, and `max` for both TTFB and total request time.
- **Exit IP & sticky-session validation**: Counts unique exit IPs, country breakdown, and verifies sticky pinning across `--count N`.
- **Strict TLS verification**: Flags invalid, self-signed, or intercepted proxy certificates.
- **Multi-protocol**: Supports `http://`, `https://`, and `socks5://` / `socks5h://` (with auth).
- **CI exit threshold**: Exits non-zero when success rate falls below `--min-success`.

## Usage

Test a proxy list file (`proxies.txt`):

```bash
python checker.py proxies.txt -t 50 --timeout 10 -o alive.txt
```

Test AfhamXProxies directly with sticky session verification:

```bash
export AFHAMX_API_KEY=your_api_key
python checker.py --pool resi --country us --state california --session test1 --count 5
```

Example output:

```text
Success rate:      5/5 (100.0%)
TTFB:              avg 712ms  p50 695ms  p90 810ms  p99 810ms  max 810ms
Total time:        avg 740ms  p50 720ms  p90 835ms  p99 835ms  max 835ms
Status codes:      200x5
Exit IPs:          1 unique
Exit countries:    USx5
Sticky session:    PASS
```

JSON report:

```bash
python checker.py proxies.txt --json --min-success 80
```
