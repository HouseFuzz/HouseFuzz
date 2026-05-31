from process_satc import get_source
from process_satc import source_func
from find_source_by_structure import get_source_by_structure, is_extern, get_source_info, get_sources_2
import ida_bytes
from get_handler_from_source import get_expand_handlers

from get_handler_name import get_name
from get_handler_name import get_name_from_guard

from get_args_withaddr import get_args_keys

from get_bininfo import get_binfo

from encoder_find import get_encoder_funcs

from transform_to_taint import transfrom_to_taint, ida_decompile_analysis

from find_multilvel_handlers import find_multlevel_handlers

from get_source_from_all import get_source_by_all

from secondary_analyzer import analyze_secondary

import idaapi
import idautils
import idc
from collections import Counter
import ida_hexrays
import json
import os
import argparse

def pretty_print_json(dict_obj):
    pretty_json = json.dumps(dict_obj, indent=4, ensure_ascii=False)
    print(pretty_json) 
    
def save_dict_to_file(your_dict, filename):
    with open(filename, 'w') as f:
        json.dump(your_dict, f, indent=4)

def filter_handler(handlers):
    result = []
    maybe_secondary = []
    for con in handlers:
        print(con["possible_name"])
        con["possible_name"] = list(set(con["possible_name"]))
        if(len(con["possible_name"]) == 0):
            con["possible_values"] = list(set(con["possible_values"]))
            maybe_secondary.append(con)
            continue
        

        con["possible_values"] = list(set(con["possible_values"]))
        result.append(con)
        
    
    
    return result, maybe_secondary


            

def fix_strtable():
    char_size = 1

    if(idaapi.get_segm_by_name(".rodata")):
        seg_start = idaapi.get_segm_by_name(".rodata").start_ea
        seg_end = idaapi.get_segm_by_name(".rodata").end_ea

        ea = seg_start
        while ea < seg_end:
            if not ida_bytes.create_strlit(ea, 0, idc.STRTYPE_C):
                ea += char_size
            else:
                ea += ida_bytes.get_item_size(ea)
                
    idaapi.auto_wait()


def set_type(func_name, type_str):
        ea = idc.get_name_ea_simple(func_name)
        if(ea != idc.BADADDR):
            _type = parse_decl(type_str, 0)  
            idc.apply_type(ea, _type, 0)


def final_fix_handlers(handlers):
    for item in handlers:
        for arg_item in item["possible_args"]:
            if (arg_item.get("type", None) is None):
                arg_item["type"] = "str"
            if (arg_item.get("possible_values", None) is None):
                arg_item["possible_values"] = []
                
    return handlers

def fix_func():
    
    
            
    set_type('hsearch_r', "int hsearch_r(int, int, int, int, int, int, int, int)")
    set_type('json_object_object_get_ex', "int json_object_object_get_ex(int , const char* , int )")
    set_type('acosNvramConfig_get', "const char* acosNvramConfig_get(char*)")
    set_type('acosNvramConfig_match', "int acosNvramConfig_match(char*, char*)")
    set_type('stristr', 'int stristr(char*, char*)')
    set_type('acosNvramConfig_set', 'int acosNvramConfig_set(char*, char*)')
    set_type('acosNvramConfig_read', 'void acosNvramConfig_read(char *k, char *r, int len)')
    set_type('acosNvramConfig_exist', 'char *acosNvramConfig_exist(char *k)')
    set_type('cgiGetValue', 'int cgiGetValue(int a1, char *a2)')
    
    
    
def _fix_func_by_addr(func_ea, type_str):
    if(func_ea != idc.BADADDR):
        _type = parse_decl(type_str, 0)  
        idc.apply_type(func_ea, _type, 0)


def filter_names(handlers):
    
    NAME_BLACK_LIST = ['text/html', 'text/css', 'image/jpeg', 'image/gif', 'text/xml']
    BAD_CONTENT = '**'
    for handle in handlers:
        new_name = []
        for name in handle["possible_name"]:
            if name in NAME_BLACK_LIST or BAD_CONTENT in name:
                continue
            new_name.append(name)
        handle["possible_name"] = new_name
    return handlers




def fix_decompile():
    for func in idautils.Functions():
        if(is_extern(func)):
            continue
        try:
            f = ida_hexrays.decompile(func)
            if f is None:
                print("unable to decompile function at 0x%08x" % func)
        except Exception as e:
            print("failed to decompile function at 0x%08x due to: %s" % (func, str(e)))

def fix_source(source_func):
    for func in source_func:
        if(is_extern(func)):
            func_argnum = idaapi.get_func(func).argsize
            if(func_argnum == 0):
                name = idaapi.get_name(func)
                signature = f"int {name}(char*, char*)"
                set_type(idaapi.get_name(func), signature)
        else:
            func_argnum = idaapi.get_func(func).argsize
            if(func_argnum  == 0):
                name = idaapi.get_name(func)
                signature = f"int {name}(char*, char*)"
                set_type(idaapi.get_name(func), signature)




def write_log(filename, head ,content):
    f = open(filename, "a+" , encoding="utf-8")
    f.write(head)
    f.write(str(content))
    f.write("\n")
    
def combine_sources(sources, sources_by_pure):
    for item in sources_by_pure:
        sources.append(item)
    return list(set(sources))

def get_sources_from_pure(pure_list):
    result = []
    for item in pure_list:
        result.append(item[1])
    return result

def main(outdir, name, bin_path):
    # 获取代码段位置
    
    
    if os.path.exists(outdir) == False:
        print("No target dir, create dir")
        os.mkdir(outdir)
    log_fname = os.path.join(outdir, "bin_info.log")
    
    
    fix_strtable()
    fix_func()
    fix_decompile()
    
    func_ptr_align=0
    
    # source = get_source(satc_result)
    sources, func_ptr_align = get_source_by_structure()
    
    sources_by_pure = get_source_by_all()
    
    
    # 合并sources_by_pure
    sources = combine_sources(sources, sources_by_pure)
    print("found sources are")
    print([hex(item) for item in sources])
    bin_info = get_source_info(sources)
    
    fix_source(sources)
    
    get_binfo(bin_info)
    get_encoder_funcs(bin_info)
    save_dict_to_file(bin_info, log_fname)

    
    # 获得handler函数，并向上下扩展handler
    handlers = get_expand_handlers(sources)
    print("get_expand_handlers finish")
    
    
    handlers = get_name(handlers, func_ptr_align)
    handlers = get_name_from_guard(handlers)
    handlers = filter_names(handlers) # 过滤一部分不是正常名称的内容，例如"/text/html"
    print(handlers)
    print(len(handlers))
    print("get_name finish")
    
    handlers = get_args_keys(handlers, sources, bin_info)
    print("get_args_keys finish")
    
    
    handlers, maybe_secondary = filter_handler(handlers)
    
    
    maybe_secondary = analyze_secondary(maybe_secondary)
    handlers.extend(maybe_secondary)
    
    pretty_print_json(handlers)
    
    dup_handlers = handlers
    ida_decompile_analysis(handlers,bin_info, sources)
    
    # 如果没有possible_type
    handlers = final_fix_handlers(handlers)
    
    resultfile = os.path.join(outdir, name)
    print(f"DEBUG reach end, save to {resultfile}")
    
    save_dict_to_file(handlers, resultfile)
    
    
    
    
    
if __name__ == "__main__":
    idc.auto_wait()
    main(idc.ARGV[1], idc.ARGV[2], idc.ARGV[3])
    idc.qexit(0)
