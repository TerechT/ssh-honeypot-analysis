# SSH Honeypot Analysis

A small honeypot project to learn how attackers behave after they guess an SSH password.

**Live report:** https://terecht.github.io/ssh-honeypot-analysis/ (sample data)

**Status:** in progress. The local test and the log analyzer are complete. Cloud deployment is planned.

## What is a honeypot?

A honeypot is a fake server that looks easy to break into. It holds nothing valuable, but it records every login attempt and every command. This project uses [Cowrie](https://github.com/cowrie/cowrie), an open-source SSH honeypot.

## Stage 1: local test

I ran Cowrie 3.1.13 in Docker on my own computer, then logged in to it as if I were the attacker.

```powershell
docker run --rm --name cowrie -p 127.0.0.1:2222:2222 cowrie/cowrie:latest
ssh -p 2222 root@localhost
```

Binding to `127.0.0.1` means only my own computer can reach the honeypot.

### What the log recorded

![Cowrie log of the local test](local-test.png)

| Time (UTC) | Event | What it shows | MITRE ATT&CK |
|---|---|---|---|
| 06:41:56 | Login `root/123456` failed | Password guessing | T1110.001 |
| 06:42:02 | Login `root/123456` failed | Password guessing | T1110.001 |
| 06:42:07 | Login `root/test123` succeeded | Access gained | T1078 |
| 06:42:21 | `whoami` | Checking the current user | T1033 |
| 06:42:26 | `uname -a` | Checking the operating system | T1082 |
| 06:42:31 | `ls /` | Looking through folders | T1083 |
| 06:42:34 | `cat /etc/passwd` | Listing user accounts | T1087.001 |
| 06:43:44 | `exit` | Session ended | |

This was my own test, not a real attack.

### What I learned

- All events share one session ID, so commands can be linked to the login that came before them.
- The source IP is `172.17.0.1`, which is Docker's internal gateway and not a real visitor address. I need to confirm that real addresses are recorded before the cloud deployment.
- The default hostname `svr04` and user `phil` are well known. An experienced attacker could use them to recognize Cowrie, so I plan to change them.

## Stage 2: log analyzer

`analyze.py` reads a Cowrie JSON log and builds the report page. It uses only the Python standard library. Run it with `py analyze.py` on Windows.

- Groups events by session and reports every finding, with a MITRE ATT&CK ID for each rule match
- Skips broken log lines and counts them
- Hides the last part of each IP address
- Escapes passwords before showing them on the page

### Problems I found and fixed

- **Missed backdoor:** the first version stopped at the first match, so a session that downloaded malware and added an SSH key was reported only as malware. It now reports every finding.
- **Stored XSS:** a password containing `<script>` ran as code in my own report. I reproduced it, then fixed it with `html.escape`.

### Known limits

- The rules look for fixed keywords, so they miss commands that attackers hide or encode.
- The analyzer has only been tested with synthetic data.

## Next steps

- [x] Build the log analyzer and report page
- [ ] Confirm that the cloud provider allows honeypots
- [ ] Deploy on a separate server with restricted admin access and outbound traffic
- [ ] Collect data for 7 to 10 days
- [ ] Analyze the real logs with Python
- [ ] Publish the real results and defensive recommendations

## Safety

- The honeypot runs in isolation and holds no real data.
- Keys, raw logs and malware samples are not published here.
- The report shows only the most commonly guessed passwords.
- Visitor IP addresses are masked, because attacking machines are often compromised victims.