import os
import json
import argparse
import re
import subprocess
import pdb


def save_dict_to_file(your_dict, filename):
    with open(filename, 'w') as f:
        json.dump(your_dict, f, indent=4)





def process2(taint_info, taint_output, save_dir, save_fname):
    print(taint_info)
    with open(os.path.join(taint_info, "bin_info.log"), "r", encoding="utf-8") as info:
        bin_info = json.load(info)
    urls = [int(x, 16) for x in bin_info["sink"]["url"]]
    base64 = [int(x, 16) for x in bin_info["sink"]["base64"]]
    
    with open(os.path.join(taint_info, "all_info.json"), "r", encoding="utf-8") as all_info:
        firm_info = json.load(all_info)
        
    for item in firm_info:
        for arg in item["possible_args"]:
            arg["value"] = []
            arg["type"] = "str"
            arg["encode"] = "normal"
    
    for taint_handler in os.listdir(taint_output):
        if "log" in taint_handler:
            continue
        tainted_file = os.path.join(taint_output, taint_handler)
        try:
            with open(tainted_file, "r", encoding="utf-8") as taint_json:
                tainted_result = json.load(taint_json)
        except Exception as e:
            print(e)
            continue
        handler_addr = taint_handler.replace(".json", "")
        
        for item in firm_info:
            for func_addr in item["func_addr"]:
                if handler_addr == func_addr:
                    for arg in item["possible_args"]:
                        
                        ida_source_call_addr = arg["call_addr"]
                        for tainted_arg in tainted_result:
                            if ida_source_call_addr > tainted_arg["source_call_addrs"][0][0] and ida_source_call_addr < tainted_arg["source_call_addrs"][0][1]:
                                # find the corresponding argument
                                if(tainted_arg["sink_func_name"] in ['atoi', 'strtol', 'strtoul', 'strtod']):
                                    arg["type"] = "int"
                                elif(tainted_arg["sink_func_name"] in ['strcmp', 'strcasecmp', 'strncasecmp', 'strncmp', 'strstr', 'strsep', 'strcspn', 'strpbrk']):
                                    cmp_strings_list = list(tainted_arg["sink_strings"].values())
                                    if(len(cmp_strings_list) > 0):
                                        arg["value"].append(cmp_strings_list[0])
                                        arg["value"] = list(set(arg["value"]))
                                elif(tainted_arg["sink_func_name"] in ['strchr', 'strrchr']):
                                    cmp_string_list = list(tainted_arg["sink_strings"].values())
                                    if(len(cmp_string_list) > 0):
                                        to_str = chr(cmp_string_list[0])
                                        arg["value"].append(to_str)
                                        arg["value"] = list(set(arg["value"]))
                                elif(tainted_arg["sink_func_addr"] in urls):
                                    arg["encode"] = "url"
                                elif(tainted_arg["sink_func_addr"] in base64):
                                    arg["encode"] = "base64"
                                else:
                                    print('SHOULD NOT COME HERE')
    
    save_fname = os.path.join(save_dir, save_fname)                             
    save_dict_to_file(firm_info, save_fname)     
    
    return firm_info   







def process(taint_info, taint_output, save_dir, save_fname):

    service_dict = []
    print(taint_info)
    
    with open(os.path.join(taint_info, "bin_info.log"), "r", encoding="utf-8") as info:
        bin_info = json.load(info)
    urls = [int(x, 16) for x in bin_info["sink"]["url"]]
    base64 = [int(x, 16) for x in bin_info["sink"]["base64"]]

    for root, dirs, file in os.walk(taint_info):
        for dirname in dirs:
            # if dirname != "146":
            #     continue
            handler_info = os.path.join(taint_info, dirname, "info.json")
            with open(handler_info, "r", encoding="utf-8") as handler_file:
                handler_json = json.load(handler_file)
            print(handler_info)
            
            # 在taint_result_dir中分析结果，整合到总文件中
            taint_result_dir = os.path.join(taint_output, dirname)
            # if dirname == "146":
                # breakpoint()
            new_poss_name = []
            for name in handler_json["possible_name"]:
                # if "/" in name:
                #     continue
                new_poss_name.append(name)
            handler_json["possible_name"] = new_poss_name
                    
            for pos_args in handler_json["possible_args"]:
                pos_args["value"] = []
                pos_args["type"] = "str" # 0表示字符串，1表示数字
                pos_args["encode"] = "normal"
                for _, _, files in os.walk(taint_result_dir):
                    for file in files:
                        if ".log" in file:
                            continue
                        with open (os.path.join(taint_result_dir, file), "r", encoding="utf-8") as outfile:
                            print("     >> check file ", os.path.join(taint_result_dir, file))
                            
                            try:
                                taint_data = json.load(outfile)
                            except Exception as e:
                                print(os.path.join(taint_result_dir, file) + " is not valid, error: " + str(e))
                                continue
                            for taint_item in taint_data:
                                if "call_addr" not in pos_args:
                                    continue 
                                source_all_addres_range = taint_item["source_call_addrs"][0]
                                if(len(source_all_addres_range) != 2):
                                    print("len(taint_item[\"source_call_addrs\"]) != 2")
                                    continue
                                
                                if((pos_args["call_addr"] >= source_all_addres_range[0]) and (pos_args["call_addr"] <= source_all_addres_range[1])):
                                    # 找到正确的taint结果，补充在info.json中
                                    # 需要进行分类。key有type, value, encode三种分类。
                                    if(taint_item["sink_func_name"] in ['atoi', 'strtol', 'strtoul', 'strtod']):
                                        pos_args["type"] = "int"
                                    
                                    elif(taint_item["sink_func_name"] in ['strcmp', 'strcasecmp', 'strncasecmp', 'strncmp', 'strstr', 'strsep', 'strcspn', 'strpbrk']):
                                        cmp_strings_list = list(taint_item["sink_strings"].values())
                                        if(len(cmp_strings_list) > 0):
                                            pos_args["value"].append(cmp_strings_list[0])
                                            pos_args["value"] = list(set(pos_args["value"]))
                                    
                                    elif(taint_item["sink_func_name"] in ['strchr', 'strrchr']):
                                        cmp_strings_list = list(taint_item["sink_strings"].values())
                                        if(len(cmp_strings_list) > 0):
                                            to_str = chr(cmp_strings_list[0])
                                            pos_args["value"].append(to_str)
                                            pos_args["value"] = list(set(pos_args["value"]))
                                    
                                    elif(taint_item["sink_func_addr"] in urls):
                                        pos_args["encode"] = "url"
                                    elif(taint_item["sink_func_addr"] in base64):
                                        pos_args["encode"] = "base64"
                                    else:
                                        print("SHOULD NOT COME HERE")
                                
                            # del pos_args["call_addr"]
                            # del pos_args["source_func"]
            service_dict.append(handler_json)
            

            
                                    
    save_fname = os.path.join(save_dir, save_fname)                             
    save_dict_to_file(service_dict, save_fname)     
    
    return service_dict                  
           
def extract_urls(file_path):
    # 定义可能的URL结尾
    url_endings = (
    "\\.htm","\\.html","\\.js","\\.cgi","\\.php","\\.asp","\\.aspx",  # 已存在
    "\\.jsp","\\.jspx","\\.do",  # Java web页
    "\\.cfm",  # ColdFusion
    "\\.py", "\\.go", "\\.rb",  # Python, Go, Ruby脚本
    "\\.xml", "\\.json",  # 数据交换
    "\\.css", "\\.ico", "\\.svg","\\.jpeg","\\.jpg","\\.png","\\.gif",  # 静态文件
    "\\.wsdl", "\\.axd", "\\.asmx",  # Web服务
    "\\.rss", "atom\\.\\w+",  # 新闻订阅
)

    pattern = "|".join([".*" + ending for ending in url_endings])

    strings = subprocess.run(["strings", file_path], capture_output=True, text=True).stdout

    urls = re.findall(pattern, strings, re.IGNORECASE)
    
    filtered = []
    for item in urls:
        if "**" in item or "<" in item or ">" in item:
            continue
        filtered.append(item)

    return list(set(filtered))


def extract_http_headers(file_path):
    http_headers = ['A-IM', 'ALPN', 'Accept', 'Accept-Additions', 'Accept-Charset', 'Accept-Datetime', 'Accept-Encoding', 'Accept-Features', 'Accept-Language', 'Accept-Patch', 'Accept-Post', 'Accept-Ranges', 'Age', 'Allow', 'Also-Control', 'Alt-Svc', 'Alt-Used', 'Alternate-Recipient', 'Alternates', 'Apply-To-Redirect-Ref', 'Approved', 'Archive', 'Archived-At', 'Article-Names', 'Article-Updates', 'Authentication-Control', 'Authentication-Info', 'Authentication-Results', 'Authorization', 'Auto-Submitted', 'Autoforwarded', 'Autosubmitted', 'Base', 'Bcc', 'Body', 'C-Ext', 'C-Man', 'C-Opt', 'C-PEP', 'C-PEP-Info', 'Cache-Control', 'CalDAV-Timezones', 'Cc', 'Close', 'Comments', 'Connection', 'Content-Alternative', 'Content-Base', 'Content-Description', 'Content-Disposition', 'Content-Duration', 'Content-Encoding', 'Content-ID', 'Content-Identifier', 'Content-Language', 'Content-Length', 'Content-Location', 'Content-MD5', 'Content-Range', 'Content-Return', 'Content-Script-Type', 'Content-Style-Type', 'Content-Transfer-Encoding', 'Content-Type', 'Content-Version', 'Content-features', 'Control', 'Conversion', 'Conversion-With-Loss', 'Cookie', 'Cookie2', 'DASL', 'DAV', 'DKIM-Signature', 'DL-Expansion-History', 'Date', 'Date-Received', 'Default-Style', 'Deferred-Delivery', 'Delivery-Date', 'Delta-Base', 'Depth', 'Derived-From', 'Destination', 'Differential-ID', 'Digest', 'Discarded-X400-IPMS-Extensions', 'Discarded-X400-MTS-Extensions', 'Disclose-Recipients', 'Disposition-Notification-Options', 'Disposition-Notification-To', 'Distribution', 'Downgraded-Bcc', 'Downgraded-Cc', 'Downgraded-Disposition-Notification-To', 'Downgraded-Final-Recipient', 'Downgraded-From', 'Downgraded-In-Reply-To', 'Downgraded-Mail-From', 'Downgraded-Message-Id', 'Downgraded-Original-Recipient', 'Downgraded-Rcpt-To', 'Downgraded-References', 'Downgraded-Reply-To', 'Downgraded-Resent-Bcc', 'Downgraded-Resent-Cc', 'Downgraded-Resent-From', 'Downgraded-Resent-Reply-To', 'Downgraded-Resent-Sender', 'Downgraded-Resent-To', 'Downgraded-Return-Path', 'Downgraded-Sender', 'Downgraded-To', 'ETag', 'Encoding', 'Encrypted', 'Expect', 'Expires', 'Expiry-Date', 'Ext', 'Followup-To', 'Forwarded', 'From', 'Generate-Delivery-Report', 'GetProfile', 'HTTP2-Settings', 'Hobareg', 'Host', 'IM', 'If', 'If-Match', 'If-Modified-Since', 'If-None-Match', 'If-Range', 'If-Schedule-Tag-Match', 'If-Unmodified-Since', 'Importance', 'In-Reply-To', 'Incomplete-Copy', 'Injection-Date', 'Injection-Info', 'Keep-Alive', 'Keywords', 'Label', 'Language', 'Last-Modified', 'Latest-Delivery-Time', 'Lines', 'Link', 'List-Archive', 'List-Help', 'List-ID', 'List-Owner', 'List-Post', 'List-Subscribe', 'List-Unsubscribe', 'List-Unsubscribe-Post', 'Location', 'Lock-Token', 'MIME-Version', 'MMHS-Acp127-Message-Identifier', 'MMHS-Codress-Message-Indicator', 'MMHS-Copy-Precedence', 'MMHS-Exempted-Address', 'MMHS-Extended-Authorisation-Info', 'MMHS-Handling-Instructions', 'MMHS-Message-Instructions', 'MMHS-Message-Type', 'MMHS-Originator-PLAD', 'MMHS-Originator-Reference', 'MMHS-Other-Recipients-Indicator-CC', 'MMHS-Other-Recipients-Indicator-To', 'MMHS-Primary-Precedence', 'MMHS-Subject-Indicator-Codes', 'MT-Priority', 'Man', 'Max-Forwards', 'Memento-Datetime', 'Message-Context', 'Message-ID', 'Message-Type', 'Meter', 'NNTP-Posting-Date', 'NNTP-Posting-Host', 'Negotiate', 'Newsgroups', 'Obsoletes', 'Opt', 'Optional-WWW-Authenticate', 'Ordering-Type', 'Organization', 'Origin', 'Original-Encoded-Information-Types', 'Original-From', 'Original-Message-ID', 'Original-Recipient', 'Original-Sender', 'Original-Subject', 'Originator-Return-Address', 'Overwrite', 'P3P', 'PEP', 'PICS-Label', 'Path', 'Pep-Info', 'Position', 'Posting-Version', 'Pragma', 'Prefer', 'Preference-Applied', 'Prevent-NonDelivery-Report', 'Priority', 'ProfileObject', 'Protocol', 'Protocol-Info', 'Protocol-Query', 'Protocol-Request', 'Proxy-Authenticate', 'Proxy-Authentication-Info', 'Proxy-Authorization', 'Proxy-Features', 'Proxy-Instruction', 'Public', 'Public-Key-Pins', 'Public-Key-Pins-Report-Only', 'Range', 'Received', 'Received-SPF', 'Redirect-Ref', 'References', 'Referer', 'Relay-Version', 'Reply-By', 'Reply-To', 'Require-Recipient-Valid-Since', 'Resent-Bcc', 'Resent-Cc', 'Resent-Date', 'Resent-From', 'Resent-Message-ID', 'Resent-Reply-To', 'Resent-Sender', 'Resent-To', 'Retry-After', 'Return-Path', 'SLUG', 'Safe', 'Schedule-Reply', 'Schedule-Tag', 'Sec-WebSocket-Accept', 'Sec-WebSocket-Extensions', 'Sec-WebSocket-Key', 'Sec-WebSocket-Protocol', 'Sec-WebSocket-Version', 'Security-Scheme', 'See-Also', 'Sender', 'Sensitivity', 'Server', 'Set-Cookie', 'Set-Cookie2', 'SetProfile', 'SoapAction', 'Solicitation', 'Status-URI', 'Strict-Transport-Security', 'Subject', 'Summary', 'Supersedes', 'Surrogate-Capability', 'Surrogate-Control', 'TCN', 'TE', 'TTL', 'Timeout', 'To', 'Topic', 'Trailer', 'Transfer-Encoding', 'URI', 'Upgrade', 'Urgency', 'User-Agent', 'VBR-Info', 'Variant-Vary', 'Vary', 'Via', 'WWW-Authenticate', 'Want-Digest', 'Warning', 'X-Content-Type-Options', 'X-Frame-Options', 'X400-Content-Identifier', 'X400-Content-Return', 'X400-Content-Type', 'X400-MTS-Identifier', 'X400-Originator', 'X400-Received', 'X400-Recipients', 'X400-Trace', 'Xref']
    

    headers = []
    
    result = subprocess.run(["strings", file_path], capture_output=True, text=True).stdout
    result = result.replace(":","")
    
    strings = result.split("\n")

    for item in http_headers:
        lower_item = item.lower()
        for str_item in strings:
            lower_str_item = str_item.lower()
            if(lower_item == lower_str_item):
                headers.append(str_item)
            

    # return headers
    headers_case = []
    headers_filtered = list(set(headers))
    for item in headers_filtered:
        new_dict = {}
        new_dict['name'] = item
        new_dict['value'] = [] 
        headers_case.append(new_dict)
    

    return headers_case


def Merge(dict1, dict2): 
    return(dict2.update(dict1)) 


def filter_service_dict(new_dict, service_dict):
    result = []
    for name in new_dict:
        for dict_names in service_dict:
            if name not in dict_names and dict_names not in name:
                result.append(name)
                
    return list(set(result))

def process_and_save_httpdict(binary_path, outdir, satc_apifile, service_dict):
    urls = extract_urls(binary_path)
    headers = extract_http_headers(binary_path)
    
    service_dict_names = []
    for item in service_dict:
        for name in item["possible_name"]:
            service_dict_names.append(name)
        
    orphan_full = []
    orphan_urls = []
    for name in urls:
        for dict_names in service_dict_names:
            if name not in dict_names and dict_names not in name:
                if name[0] == "/":
                    orphan_full.append(name)
                else:
                    orphan_urls.append(name)
    
    with open(satc_apifile, "r", encoding="utf-8") as satc_api_fp:
    
        satc_api = json.load(satc_api_fp)
    
        new_name = satc_api["name"] + orphan_urls
        new_name = list(set(new_name))
        
        new_full = satc_api["full"] + orphan_full
        new_full = list(set(new_full))
        
        new_name = filter_service_dict(new_name, service_dict_names)
        new_full = filter_service_dict(new_full, service_dict_names)

        satc_api["headers"] = headers
        
        # 这里headers需要写成新的形式
        satc_api["name"] = new_name
        satc_api["full"] = new_full
    
        save_fname = os.path.join(outdir, "api.dict")

        save_dict_to_file(satc_api, save_fname)
    
    
    
    
    

           
def main():
    parser = argparse.ArgumentParser(description="combine static analysis to dict")
    parser.add_argument("-b", "--binary", dest="binary", required=True, help="binary path", default="/home/iot/wzq/FirmMulti/firmware/static_analysis/firmware/netgear/ex2700-1.0.0.26.zip/net-cgi")
    parser.add_argument("-api", "--apifile", dest="apifile", required=True, help="satc api.dict file", default="/home/iot/xhy/HouseFuzz/data/corpus_equafl/backups/http/satc_result/dlink/dap-1522-reva_1.41b02/simple/api.dict")
    parser.add_argument("-ti", "--taint_info", dest="taint_info", required=True, help="taint info directory", default="/home/iot/wzq/FirmMulti/firmware/equafl_dataset/netgear/ex2700/taint/net-cgi_output")
    parser.add_argument("-to", "--taint_output", dest="taint_output", required=True, help="taint output directory", default="/home/iot/wzq/FirmMulti/firmware/equafl_dataset/netgear/ex2700/taint/taint_out")
    parser.add_argument("-o", "--outdir", dest="outdir", required=True, help="The output directory", default="/home/iot/wzq/FirmMulti/firmware/equafl_dataset/netgear/ex2700/taint/out_dict")
    parser.add_argument("-n", "-name", dest="outname", required=True, help="output filename", default="ex2700.log")
    
    args = parser.parse_args()
    print(args.taint_info)
    
    if (os.path.exists(args.outdir) is False):
        os.mkdir(args.outdir)
        
    
    # service_dict = process(args.taint_info, args.taint_output, args.outdir, args.outname)
    
    service_dict = process2(args.taint_info, args.taint_output, args.outdir, args.outname)
    
    process_and_save_httpdict(args.binary, args.outdir, args.apifile, service_dict)
    
    
    
           
                        
if __name__ == "__main__":
     print("1")
     main()
        
            
