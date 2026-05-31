# 批量运行程序
import os
import subprocess
from threading import Timer

# FIRMWARE_ROOT = "E:\\master2_spring\\firmware\\RQ1-EQUAFL-dataset\\static_analysis\\static_binary"
FIRMWARE_ROOT = "E:\\master2_spring\\firmware\\RQ2-Real-world\\copy_firmware\\copy_firmware"
script_main = "E:\\master2_spring\\firmmulti\\dict_gen\\dict_gen\\src\\main.py"
# REMOTE_BINPATH = "/home/iot/wzq/FirmMulti/firmware/static_analysis/firmware"

vendor_blacklist = ["asus", "trendnet", "totolink"]

firm_blacklist = ["r6900p-1.3.3.154.zip", "ex3700-1.0.0.98.zip"]

def kill_command(p):
    p.kill()
    
def execute(command, timeout):
    # 执行shell命令
    p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # 设置定时器去终止这个命令
    timer = Timer(timeout, kill_command, [p])

    try:
        timer.start()
        stdout, stderr = p.communicate()
        return_code = p.returncode
        print(return_code)
        print(stdout)
        print(stdout)
    except Exception as ex:
        print(ex)
    finally:
        timer.cancel()

for vendor in os.listdir(FIRMWARE_ROOT):
    if(vendor in vendor_blacklist):
        continue
    vendor_root = os.path.join(FIRMWARE_ROOT, vendor)
    for firmware_name in os.listdir(vendor_root):
        if(firmware_name in firm_blacklist):
            continue
        print("processing: " + firmware_name)
        firmware_dir = os.path.join(vendor_root, firmware_name)
        
        firmware_content = os.listdir(firmware_dir)
        for filename in firmware_content:
            if filename == "api.dict":
                continue
            if filename.find("_output") != -1:
                continue
            if(filename.find(".id0") != -1 or filename.find(".id1") != -1 or filename.find(".nam") != -1 or filename.find(".id2") != -1 or filename.find(".til") != -1):
                continue
            output_dir = os.path.join(firmware_dir, filename+"_output")
            if os.path.exists(output_dir) == False:
                    os.mkdir(output_dir)
            log_path = os.path.join(output_dir, "log.txt")
            outname = filename+"_dict.json"
            cmd = ["python", script_main, "-i", os.path.join(firmware_dir, filename), "-d", log_path, "-f", outname, "-c", "1", "-o", output_dir]
            print (" ".join(cmd))
            execute(cmd, 600)
            
            
