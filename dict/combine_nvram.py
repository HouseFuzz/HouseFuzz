import os

def combine_files(input_folder, output_file):
    # 打开输出文件
    with open(output_file, 'w', encoding='utf-8') as outfile:
        # 遍历文件夹中的所有文件
        for filename in os.listdir(input_folder):
            file_path = os.path.join(input_folder, filename)
            if os.path.isfile(file_path):
                # 读取文件内容
                with open(file_path, 'r', encoding='utf-8') as infile:
                    content = infile.read().strip()
                # 写入输出文件
                outfile.write(f"{filename}={content}\n")

# 使用示例
input_folder = '/home/iot/wzq/FirmMulti/firmware/netgear/netgear_ex3700/ex3700_1.0.0.98/debug/fs/gh_nvram'  # 替换为你的文件夹路径
output_file = '/home/iot/wzq/FirmMulti/firmware/netgear/netgear_ex3700/ex3700_1.0.0.98/debug/all_nvram.ini'
combine_files(input_folder, output_file)
