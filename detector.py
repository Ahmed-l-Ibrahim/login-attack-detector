failed = 0

with open("sample_auth.log") as log:
    for line in log:
        if "Failed password" in line:
            failed += 1

print("Failed logins:", failed)