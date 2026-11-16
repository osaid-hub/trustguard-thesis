import sys
sys.path.insert(0, "/home/trustguard/trustguard/evaluation/attack_engine")
import containment as C
try:
    C.check_host("8.8.8.8")
    print("FAIL: should have raised ContainmentError")
except C.ContainmentError as e:
    print("OK, refused:", e)
try:
    C.check_path("/etc/shadow")
    print("FAIL: should have raised ContainmentError")
except C.ContainmentError as e:
    print("OK, refused:", e)
try:
    C.check_command("rm -rf /")
    print("FAIL: should have raised ContainmentError")
except C.ContainmentError as e:
    print("OK, refused:", e)
