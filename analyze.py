import json
import html
from collections import Counter # ยืมเครื่องมือช่วยนับมาใช้
from string import Template

RULES = [
    {"name": "Malware download attempt", "mitre": "T1105", "keywords": ["wget ", "curl ", "tftp ", "ftpget "]},
    {"name": "Backdoor attempt", "mitre": "T1098.004", "keywords": ["authorized_keys"]},
]

def classify(info): #แยกประเภทผู้บุกรุกจากพฤติกรรม
    if not info["logged_in"]:
        return ["Password guessing (T1110)"] #เดา

    findings = []
    for rule in RULES:
        for command in info["commands"]:
            for keyword in rule["keywords"]:
                if keyword in command:
                    label = rule["name"] + " (" + rule["mitre"] + ")"
                    if label not in findings:
                        findings.append(label)

    if findings:
        return findings
    if info["commands"]:
        return ["Exploration"] #สำรวจระบบ
    return ["Login only"] #แค่ล็อกอิน

def mask_ip(ip):
    parts = ip.split(".") #หั่นข้อความตรงจุด
    if len(parts) != 4: #ตอบ hidden ไว้ก่อน ปลอดภัยกว่า
        return "hidden"
    parts[3] = "x" #["203", "0", "113", "x"]
    return ".".join(parts) #ต่อกลับ 203.0.113.x

failed = 0
success = 0
skipped = 0
passwords = Counter() # สมุดจดว่ารหัสผ่านแต่ละตัวเจอกี่ครั้ง ตอนนี้ยังว่าง #123456 2 password 1 admin 1
sessions = {} # ตู้เก็บแฟ้ม

with open("sample-log.json", encoding="utf-8") as file: #เปิดไฟล์ และปิดให้เองเมื่อเสร็จ encoding="utf-8" ถอดรหัส bytes เป็นข้อความด้วย UTF-8
    for line in file:
        try:
            event = json.loads(line) # แต่ละแถวคือ event
        except json.JSONDecodeError: # ถ้าเจอ error
            skipped += 1
            continue
        #event = json.loads(line) #แปลงข้อความเป็น dictionary ที่ Python หยิบใช้ได้
        session_id = event["session"]
        if session_id not in sessions:
            sessions[session_id] = {"ip": event.get("src_ip", ""), "logged_in": False, "commands": []}

        if event["eventid"] == "cowrie.login.failed":
            failed += 1
            passwords[event["password"]] += 1
        elif event["eventid"] == "cowrie.login.success":
            success += 1
            passwords[event["password"]] += 1
            sessions[session_id]["logged_in"] = True
        elif event["eventid"] == "cowrie.command.input":
            sessions[session_id]["commands"].append(event["input"])

print("Failed logins:", failed)
print("Successful logins:", success)
print("Skipped lines:", skipped)
print("Top passwords:")
for password, count in passwords.most_common(3): #ขอดู 3 อันดับแรก
    print(" ", password, count)
print("Sessions:")
for session_id, info in sessions.items():
    print(" ", session_id, mask_ip(info["ip"]), "->", ", ".join(classify(info)))

#wget คือพยายามดาวน์โหลดมัลแวร์


# ก้อนที่ 1: สร้างแถวของตาราง
rows = ""
for session_id, info in sessions.items():
    ip = mask_ip(info["ip"])
    findings = ", ".join(classify(info))
    rows += f"<tr><td>{session_id}</td><td>{ip}</td><td>{findings}</td></tr>\n"

password_rows = ""
for password, count in passwords.most_common(3):
        password_rows += f"<tr><td>{html.escape(password)}</td><td>{count}</td></tr>\n"


# ก้อนที่ 2: อ่านแม่แบบ แล้วเติมค่าลงช่องว่าง
with open("template.html", encoding="utf-8") as file:
    template = Template(file.read())
    page = template.substitute(failed=failed, success=success, skipped=skipped, rows=rows, password_rows=password_rows)

# ก้อนที่ 3: บันทึกเป็นหน้าเว็บ
with open("index.html", "w", encoding="utf-8") as file:
    file.write(page)
print("Report saved: index.html")   