import ida_hexrays
import json
import re
import idautils
import ida_idaapi
import idaapi
import ida_funcs
import idc
import ida_idp
import ida_bytes
import os

def get_main_addr():
    # 获取main函数地址并返回
    main_addr = 0
    main = idc.get_name_ea_simple("main")
    if main != None and main != 0xffffffff:
        main_addr = main
        return main_addr
    # 没有Main的符号
    entry_point = idaapi.get_inf_structure().start_ea
    main_addr = 0

    def follow_call(ea):
        cmd = idc.GetDisasm(ea)
        if "B" in cmd:
            operand = cmd.split(' ')[-1]
            if operand.startswith('_'):
                return idc.get_name_ea_simple(operand)
            else:
                return idc.get_operand_value(ea, 0)
        return None
    

    for ea in idautils.FuncItems(entry_point):

        target = follow_call(ea)
        if target is None:
            continue
    
        target_name = idc.get_func_name(target)
        # print(target_name)
        if target_name.startswith('__uClibc_main') or target_name.startswith('__libc_start_main'):
            while True:
                disasm = idc.GetDisasm(ea)
                if "sub_" not in disasm:
                    ea = idc.prev_head(ea)
                    continue
                else:
                    break
            main_ptr = idc.get_operand_value(ea, 1)
            if(main_ptr != None):
                main_content = ida_bytes.get_dword(main_ptr)
            if(ida_funcs.get_func(ea) != None):
                main_addr = main_content
            else:
                main_addr = main_ptr
            return main_addr
        

        
def analyze_secondary(maybe_secondary):
    class Finder(object):
        # https://evilpan.com/2022/11/04/path-finder/
        def __init__(self):
            self.s1 = [] # main stack
            self.s2 = [] # neighbor stack
            self.visited = {}

        def get_neighbors(self, node):
            neighbors = set()
            for xref in idautils.CodeRefsTo(node, False):
                caller = ida_funcs.get_func(xref)
                if caller is None:
                    continue
                neighbors.add(caller.start_ea)
            return neighbors

        def build_dual(self, node):
            self.s1.append(node)
            self.visited[node] = True
            neighbors = self.get_neighbors(node)
            for n in list(neighbors):
                if self.visited.get(n) is True:
                    neighbors.remove(n)
            self.s2.append(neighbors)
            # assert(len(self.s1) == len(self.s2))

        def cut_dual(self):
            self.s2.pop()
            node = self.s1.pop()
            self.visited[node] = False

        def find(self, source, sink):
            print("start searching path {:#x} -> {:#x}".format(source, sink))
            self.s1.clear()
            self.s2.clear()
            # build dual stack
            self.build_dual(sink)
            while len(self.s1) > 0:
                neighbors = self.s2.pop()
                if len(neighbors) > 0:
                    new_node = neighbors.pop()
                    self.s2.append(neighbors) # remains
                    self.build_dual(new_node)
                else:
                    # empty neighbors
                    self.s2.append(None) # dummy
                    self.cut_dual()
                    continue
                if self.s1[-1] == source:
                    # found a path
                    yield list(reversed(self.s1))
                    self.cut_dual()
    # 这些handler函数可能是没有名字————因为不在data段，也没有被strcmp所guard
    # 这些secondary中可能包含了有uri dispatch功能的key，可以分析这些函数的特征，找到可能的key是什么
    # 不过也存在另一种情况，函数名和函数不是紧密相连。这种情况还没有处理
    
    # 这些函数有以下特征
    # 调用位置靠近main函数(控制流分析)
    # 从source获取的内容将参与和许多possible keys的比较(污点分析)
    return_list = []
    print("start analyzing secondary")
    main_addr = get_main_addr()
    if main_addr is None:
        return []
    
    
    for item in maybe_secondary:
        
        item["is_secondary"] = 0
        # 寻找从main到这个函数的调用层数
        for func in item["func_addr"]:
            print("analyzing secondary " + func)
            if main_addr == int(func, 16):
                item["is_secondary"] = 1
                return_list.append(item)
                continue
            
            e = Finder()
            path = list(e.find(main_addr, int(func, 16)))
            
            if(len(path) < 3 and len(path) > 0):
                item["is_secondary"] = 1
                return_list.append(item)
                
    return return_list