import os  
import subprocess  
from concurrent.futures import ProcessPoolExecutor, as_completed  
  
FIRMWARE_ROOT = "E:\\master2_spring\\firmware\\RQ1-EQUAFL-dataset\\static_analysis\\static_binary"  
script_main = "E:\\master2_spring\\firmmulti\\dict_gen\\dict_gen\\src\\main.py"  
  
def process_firmware(vendor, firmware_name, firmware_path):  
    firmware_dir = os.path.join(FIRMWARE_ROOT, vendor, firmware_name)  
    firmware_content = os.listdir(firmware_dir)  
    for filename in firmware_content:  
        if filename == "api.dict" or filename.endswith("_output"):  
            continue  
        output_dir = os.path.join(firmware_dir, filename + "_output")  
        if not os.path.exists(output_dir):  
            os.makedirs(output_dir)  
        log_path = os.path.join(output_dir, "log.txt")  
        outname = filename + "_dict.json"  
        cmd = [  
            "python", script_main,  
            "-i", os.path.join(firmware_dir, filename),  
            "-d", log_path,  
            "-f", outname,  
            "-c", "1",  
            "-o", output_dir  
        ]  
        print(" ".join(cmd))  
        try:  
            subprocess.run(cmd, check=True)  
        except subprocess.CalledProcessError as e:  
            print(f"Error processing {filename} in {firmware_name} ({vendor}): {e}")  
  
def main():  
    with ProcessPoolExecutor(max_workers=10) as executor:  
        future_to_task = {}  
        for vendor in os.listdir(FIRMWARE_ROOT):   
            vendor_root = os.path.join(FIRMWARE_ROOT, vendor)  
            for firmware_name in os.listdir(vendor_root):  
                firmware_path = os.path.join(vendor_root, firmware_name)  
                if os.path.isdir(firmware_path):  # 确保是一个目录  
                    future = executor.submit(process_firmware, vendor, firmware_name, firmware_path)  
                    future_to_task[future] = (vendor, firmware_name)  
  
        # 等待所有任务完成  
        for future in as_completed(future_to_task):  
            vendor, firmware_name = future_to_task[future]  
            try:  
                future.result()  # 这将抛出异常，如果子进程出错  
                print(f"Processed {firmware_name} successfully in {vendor}.")  
            except Exception as e:  
                print(f"Failed to process {firmware_name} in {vendor}: {e}")  
  
if __name__ == "__main__":  
    main()