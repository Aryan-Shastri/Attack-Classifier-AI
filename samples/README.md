# Synthetic Demonstration Logs

`sample_logs.jsonl` contains **12 synthetic, inert demonstration log records** formatted to match the 8-field `cj.log` schema (`[field_0, field_1, timestamp, ip_address, possible_port, user_agent, language, secondary_ip]`).

- All IP addresses use RFC 5737 documentation ranges (`198.51.100.0/24` and `203.0.113.0/24`).
- Payloads are non-executable test strings for demonstrating parsing, feature extraction, and model inference in Sentinel AI.
- No private or production log data is included.
