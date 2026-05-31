import os
import argparse
import subprocess
import time
IDA_PATH = "D:\IDA_Pro_7.7_Portable\IDA_Pro_7.7_Portable/ida.exe"



def main_new():

    parser = argparse.ArgumentParser(description="dict_gen by structure searching")
    parser.add_argument("-i", "--input", dest="input_bin", required=True, help="The binary file to process")
    parser.add_argument("-f", "--filename", dest="filename", required=True, help="output file name")
    parser.add_argument("-b", "--bin_path", dest="bin_path", required=False, help="target binary absolute path", default="test")
    parser.add_argument("-o", "--outdir", dest="outdir", required=True, help="The output directory")
    parser.add_argument("-d", "--debugpath", dest="debugpath", required=False, help="debug file absolute path")
    parser.add_argument("-c", "--createidb", dest="createidb", required=False, help="set -c=1 to create idb, -c=0 to reuse idb")

    args = parser.parse_args()
    
    if os.path.exists(args.outdir) == False:
        os.mkdir(args.outdir)
    
    print("processing: ", args.input_bin)

    ida_command = os.path.join(os.getcwd(), "main_analysis.py") + " " + args.outdir + " " + args.filename + " " + args.bin_path
    cgibin_idacmd = os.path.join(os.getcwd(), "cgibin_parser.py") + " " + args.outdir + " " + args.filename + " " + args.bin_path
    # print(ida_command)
    # 调用main_analysis
    start = time.time()
    if(args.debugpath):
        if(args.createidb == "1"):
            if(args.input_bin.find("cgibin") == -1):
                command = [IDA_PATH, "-L"+args.debugpath, "-c", "-A", "-S"+ida_command, args.input_bin]
            else:
                command = [IDA_PATH, "-L"+args.debugpath, "-c", "-A", "-S"+cgibin_idacmd, args.input_bin]
            print(" ".join(command))
            subprocess.run(command)
        else:
            if(args.input_bin.find("cgibin") == -1):
                command = [IDA_PATH, "-L"+args.debugpath, "-A", "-S"+ida_command, args.input_bin]
            else:
                command = [IDA_PATH, "-L"+args.debugpath, "-c", "-A", "-S"+cgibin_idacmd, args.input_bin]
            subprocess.run(command)
    else:
        command = [IDA_PATH, "-c", "-A", "-S"+ida_command, args.input_bin]
        subprocess.run(command)
    
    end = time.time()
    elapse = end - start
    with open(os.path.join(args.outdir, "time.txt"), "a+", encoding="utf-8") as timef:
        timef.write(args.input_bin + " " + str(elapse) + "s")
    
    
   
if __name__ == "__main__":
    main_new()