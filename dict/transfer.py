# 将本地ida处理之后的文件发送到远程
import os
import subprocess
LOCAL_PATH = "E:\\master2_spring\\firmware\\RQ1-EQUAFL-dataset\\static_analysis\\firmware"
REMOTE_STORE_PATH = "/home/iot/xhy/HouseFuzz/data/corpus_equafl/backups/http/static_result"


def transfer_local_to_remote():
    for vend in os.listdir(LOCAL_PATH):
        vend_path = os.path.join(LOCAL_PATH, vend)
        for firmware in os.listdir(vend_path):
            firmware_dir = os.path.join(vend_path, firmware)
            cmd = ["scp", firmware_dir, "iot@10.176.37.16:"+REMOTE_STORE_PATH+"/"+vend]
            print(cmd)
            # subprocess.run(cmd)
        




dlink_dirname = ['dap-2310-reva_1.16rc028', 'dsp-w215-reva_114b04', 'dap-3662-reva_2.01rc098', 'dap-2230-reva_2.00', 'dap-2330-reva_1.06rc020', 'dir-850l-reva_1.10b08', 'dir-818l-reva_1.05b01', 'dap-3520-reva_1.15', 'dap-2360-reva_1.10', 'dap-2553-reva_1.30', 'dap-2660-reva_2.00r140', 'dap-1650-reva_1.03b07', 'dap-2695-reva_2.00r131', 'go-rt-ac750-reva_1.01b03', 'dir-818lw-reva_1.05b01', 'dap-1522-reva_1.41b02']
netgear_dirname = ['xavn2001v2-0.4.0.7', 'wndr3700v2-1.0.0.8', 'wndr37avv2-1.0.0.10', 'wndrmacv1-1.0.0.20', 'wnr2500-1.0.0.24', 'wpn824v3-1.0.8', 'wnce4004-1.0.0.22', 'wnr1000v1-1.0.1.5', 'wn802tv2-3.1.1', 'wnap320-2.0', 'wndrmacv2-1.0.0.4', 'jnr3300-1.0.0.34', 'wnr2000v1-1.1.3.9', 'wndrmac-1.0.0.10', 'xwn5001-0.4.1.1', 'wn2000rptv1-1.0.1.20']
trendnet_dirname = ['tew-634gru-1.01b14', 'tew-652brp-1.10.29', 'tew-632brp-1.010b32', 'tew-673gru-1.00b40']

def transfer_remote_to_local():
    # 远程satc文件api.dict传输到本地
    REMOTE_SATC_RESULT = "/home/iot/xhy/HouseFuzz/data/corpus_equafl/backups/http/satc_result/"
    for vendor in ['dlink', 'netgear', 'trendnet']:
        path = REMOTE_SATC_RESULT + vendor + "/"
        if vendor == "dlink":
            use_dirname = dlink_dirname
        elif vendor == "netgear":
            use_dirname = netgear_dirname
        elif vendor == "trendnet":
            use_dirname = trendnet_dirname
        for firmware in use_dirname:
            firmware_path = path + firmware + "/simple/api.dict"
            # print(firmware_path)
            # 将api.dict写入对应的文件夹
            local_vendor_dir = os.path.join(LOCAL_PATH, vendor)
            for local_firmware_name in os.listdir(local_vendor_dir):
                if local_firmware_name.find(firmware) != -1:
                    # 找到文件，需要scp
                    local_firmware_path = os.path.join(local_vendor_dir, local_firmware_name)
                    cmd = ["scp", "iot@10.176.37.16:"+firmware_path, local_firmware_path]
                    print(cmd)
                    if os.path.exists(os.path.join(local_firmware_path, "api.dict")):
                        continue
                    # yes = input("yes? >")
                    # if yes == "y":
                    #     subprocess.run(cmd)
                    # else:
                    #     exit(-1)
                    subprocess.run(cmd)
            
            
# transfer_remote_to_local()
transfer_local_to_remote()        