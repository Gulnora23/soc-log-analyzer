import json

failed_logins = {}
suspicious_ips = []

with open("sample_logs.jsonl", "r") as file:
for line in file:
event = json.loads(line)

    ip = event["ip"]
    event_type = event["event"]

    if event_type == "failed_login":
        failed_logins[ip] = failed_logins.get(ip, 0) + 1

    if event_type == "successful_login":
        if failed_logins.get(ip, 0) >= 3:
            suspicious_ips.append(ip)print("SOC LOG ANALYZER")
print("----------------")

print("Failed login attempts:")

for ip, count in failed_logins.items():
print(ip, "-", count)

print("\nSuspicious IP addresses:")

for ip in suspicious_ips:
print(ip)
