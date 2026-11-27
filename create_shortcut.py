import os
import sys
import subprocess

def main():
    cwd = os.path.dirname(os.path.abspath(__file__))
    lnk_path = os.path.join(cwd, "Secure Notepad.lnk")
    py_script = os.path.join(cwd, "secure_notepad.py")
    ico_path = os.path.join(cwd, "assets", "notepad_icon.ico")

    py_dir = os.path.dirname(sys.executable)
    pythonw_path = os.path.join(py_dir, "pythonw.exe")
    if not os.path.exists(pythonw_path):
        pythonw_path = "pythonw.exe"

    ps_code = f"""
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut('{lnk_path}')
$s.TargetPath = '{pythonw_path}'
$s.Arguments = '"{py_script}"'
$s.WorkingDirectory = '{cwd}'
$s.IconLocation = '{ico_path},0'
$s.Description = 'IIT Bombay Secure Notepad - Hardware Encrypted'
$s.Save()
"""
    res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_code], capture_output=True, text=True)
    if os.path.exists(lnk_path):
        print(f"[OK] Created Windows shortcut with icon: {lnk_path}")
    else:
        print(f"[ERROR] Could not create shortcut: {res.stderr}")

if __name__ == "__main__":
    main()
