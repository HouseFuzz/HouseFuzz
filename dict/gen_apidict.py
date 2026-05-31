
import subprocess
import re
import argparse
import json
import os
import mmap


def extract_strings(file_path, min_length=4):
    """
    从文件中提取可打印的字符串
    :param file_path: 文件路径
    :param min_length: 最小字符串长度
    :return: 包含可打印字符串的列表
    """
    strings = []
    with open(file_path, "rb") as f:
        # 使用mmap映射文件内容
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        
        # 遍历文件,查找可打印的字符串
        start = 0
        while True:
            # 查找下一个可打印字符
            start = mm.find(b"\x20", start)
            if start == -1:
                break
            
            # 查找字符串结尾
            end = mm.find(b"\x00", start)
            if end == -1:
                break
            
            # 提取字符串并检查长度
            string = mm[start:end].decode("ascii", errors="ignore")
            if len(string) >= min_length:
                strings.append(string)
            
            # 继续搜索
            start = end + 1
    
    return strings


def extract_strings_v2(file) :
    chars = r"A-Za-z0-9/\-:.,_$%'()[\]<> "
    shortestReturnChar = 4
    regExp = '[%s]{%d,}' % (chars, shortestReturnChar)
    pattern = re.compile(regExp)
    with open(file, 'rb') as f:
        return pattern.findall(f.read())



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
    "cgi", "sgi", "xgi"
)

    pattern = "|".join([".*" + ending for ending in url_endings])

    strings = subprocess.run(["strings", file_path], capture_output=True, text=True).stdout

    urls = re.findall(pattern, "\n".join(strings), re.IGNORECASE)
    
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
    
    
    
    # 仅保留service_dict中不存在的url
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
    
        save_fname = os.path.join(outdir, "updated_api.dict")
        print(satc_api)





if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="api dict gen by string pattern matching")
    parser.add_argument("-i", "--input", dest="input_bin", required=False, help="The binary file to process", default="E:\master2_spring\\firmware\RQ1-EQUAFL-dataset\static_analysis\\firmware\dlink\dap-2330-reva_1.06rc020.ZIP\cli")
    parser.add_argument("-a", "--apidict", dest="apidict", required=False, help="api dict by satc", default="E:\master2_spring\\firmware\RQ1-EQUAFL-dataset\static_analysis\\firmware\dlink\dap-2330-reva_1.06rc020.ZIP\\api.dict")
    parser.add_argument("-o", "--outdir", dest="outdir", required=False, help="output directory", default="E:\master2_spring\\firmware\RQ1-EQUAFL-dataset\static_analysis\\firmware\dlink\dap-2330-reva_1.06rc020.ZIP")
    parser.add_argument("-md", "--main_dict", dest="main_dict", required=False, help="main service dict", default="E:\master2_spring\\firmware\RQ1-EQUAFL-dataset\static_analysis\\firmware\dlink\dap-2330-reva_1.06rc020.ZIP\cli_output\cli_dict.json")
    
    
    
    
    args = parser.parse_args()
    with open(args.main_dict, "r", encoding="utf-8") as main_dict:
        main_dict_fp = json.load(main_dict)
        process_and_save_httpdict(args.input_bin, args.outdir, args.apidict, main_dict_fp)