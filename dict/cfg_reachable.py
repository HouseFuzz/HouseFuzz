import idc
import idautils
import idaapi
import queue
import json
from collections import deque
from find_source_by_structure import is_extern

import time
# from sets import Set
# import pydot
# from cfg_dis import *



MAX_NUM = 0xffff
class vertex:
    def __init__(self, block=0):
        self.block = block
        self.dist = MAX_NUM
        self.succs = []
        

class func_cfg:
    def __init__(self, start_ea=0, end_ea=0):
        self.vec_list = []
        self.start_ea = start_ea
        self.end_ea = end_ea

    def plus_one(self, my_list):
        new_list = []
        for con in my_list:
            new_list.append(con+1)
        return new_list

    def find_vec(self, block):
        if len(self.vec_list) == 0:
            return False
        else:
            for con in self.vec_list:
                if(con.block.start_ea == block.start_ea):
                    return True
        return False


    def print_vec(self, vertex, verbose=1):
        if(verbose):
            print("vert.addr:", hex(vertex.block.start_ea))
            print("vert.dist", vertex.dist)
            for succ in vertex.succs:
                print(" succs:", hex(succ.block.start_ea))
        else:
            print("vert.addr:", hex(vertex.block.start_ea))
            print("vert.dist", vertex.dist)







    def build_graph(self, start, end):
        count = 0        
        
        for func in idautils.Functions(start, end):
            f = idaapi.get_func(func)
            if f:
                for block in idaapi.FlowChart(f):
                    if self.find_vec(block):
                        continue
                    new_vec = vertex(block)
                    
                    for succ in block.succs():
                        # print("block succ addr is ", hex(succ.start_ea))
                        new_vec2 = vertex(succ)
                        new_vec.succs.append(new_vec2)
                    # print_vec(new_vec)
                    self.vec_list.append(new_vec) 
                    
        for con in self.vec_list:
            len_suc = len(con.succs)
            for i in range(0, len_suc):
                for in_con in self.vec_list:
                    if(con.succs[i].block.start_ea == in_con.block.start_ea):
                        con.succs[i] = in_con
                        break
                   
                

# build_graph(0x15718, 0x1585C)




    def shortest_path(self, x):
        q = queue.Queue()
        q.put(x)
        while not q.empty():
            m = q.get()
            for succ in m.succs:
                if(succ.dist == MAX_NUM):
                    succ.dist = m.dist+1
                    q.put(succ)
                # print_vec(succ,0)
                
        for con in self.vec_list:
            if(con.dist == MAX_NUM):
                con.dist = MAX_NUM



    def set_start(self, addr):
        for con in self.vec_list:
            if(con.block.start_ea == addr):
                con.dist = 0
                return con


    def get_shortest_dist(self, start, end):
        start_con = self.set_start(start)
        # print(start_con)
        self.shortest_path(start_con)
        dist = -1
        for con in self.vec_list:
            # print("end: 0x%x, con.block.start_ea: 0x%x, con.block.end_ea:0x%x" % (end, con.block.start_ea, con.block.end_ea))
            if end is None or con.block.start_ea is None or con.block.end_ea is None:
                continue
            if(end >= con.block.start_ea and end < con.block.end_ea):
                dist = con.dist
        # if(dist == "UNREACHABLE"):
        #     dist = -1
        return dist
        
        
        
def get_basic_block_start(address):
    func_start = idc.get_func_attr(address, idc.FUNCATTR_START)
    
    if func_start == idc.BADADDR:  # 地址未在函数内
        return None
    
    block_start = address
    while block_start > func_start:
        prev_address = idc.prev_head(block_start)
        if idc.is_flow(idc.get_full_flags(prev_address)):
            block_start = prev_address
        else:
            break
            
    return block_start
    


def get_func_start_end(func_ea):
    func_start = idc.get_func_attr(func_ea, idc.FUNCATTR_START)
    
    if func_start != idc.BADADDR:
        func_end = idc.get_func_attr(func_start, idc.FUNCATTR_END)
    
        return func_start, func_end
    else:
        return None, None



def cfg_dis_cal(start, end):
    start_addr, end_addr = get_func_start_end(start)
    # start_addr = get_basic_block_start(start)
    # print(hex(start_addr), hex(end_addr))
    cfg = func_cfg(start_addr, end_addr)
    cfg.build_graph(start_addr, end_addr)
    # print(hex(start), hex(end))
    dis = cfg.get_shortest_dist(start, end)
    return dis
    







def is_library_function(ea):
    seg = idaapi.getseg(ea)
    segment_name = idc.get_segm_name(seg.start_ea)
    if segment_name.startswith(".text") or segment_name.startswith(".code"):
        return False
    else:
        return True


def generate_graph():
	callees = dict()

	# Loop through all the functions in the binary
	for function_ea in idautils.Functions():

		f_name = idc.get_func_name(function_ea)
		# For each of the incoming references
		for ref_ea in idautils.CodeRefsTo(function_ea, 0):
		
			# Get the name of the referring function
			caller_name = idc.get_func_name(ref_ea)
			
			# Add the current function to the list of functions
			# called by the referring function
			callees[caller_name] = callees.get(caller_name, set())

			callees[caller_name].add(f_name)
	return callees

def generate_graph_func(graph, func_ea):
    func_graph = {}
    fname = idc.get_func_name(func_ea)
    
    root = graph.get(fname, None)
    
    if root is None:
        return {}
    else:
        func_graph[fname] = root
        # root is a set of called functions
        value_to_add = list(root)
        while len(value_to_add) > 0:
            # add sub function until nothing is found
            item = value_to_add.pop()
            if is_extern(idc.get_name_ea_simple(item)):
                continue
            item_root = graph.get(item)
            if item_root is None:
                continue
            func_graph[item] = item_root
            subcalls = list(item_root)
            for subcallees in subcalls:
                if is_extern(idc.get_name_ea_simple(subcallees)):
                    continue
                if subcallees in func_graph.keys():
                    continue
                value_to_add.append(subcallees)
            
    return func_graph
    


def cg_shortest_path(graph, start, end):
    queue = deque([[start]])
    while queue:
        path = queue.popleft()
        node = path[-1]
        if node == end:
            return path
        for next_node in graph.get(node, []):
            if next_node not in path:
                queue.append(path + [next_node])





def get_basic_block(func_a, func_b):
    # 获取函数的地址
    func_a_ea = idc.get_name_ea_simple(func_a)
    func_b_ea = idc.get_name_ea_simple(func_b)

    # 遍历函数a的所有基本块
    func = idaapi.get_func(func_a_ea)
    flowchart = idaapi.FlowChart(func)
    for block in flowchart:
        # print(block.start_ea)
        block_ea = block.start_ea
        # 遍历基本块中的所有指令
        for head in idautils.Heads(block.start_ea, block.end_ea):
            # 检查是否为bl/blx指令
            # print(idc.print_insn_mnem(head))
            if idc.print_insn_mnem(head) in ('BL', 'BLX'):
                # 检查调用的函数是否为函数b
                if idc.get_operand_value(head, 0) == func_b_ea:
                    return block_ea



def cal_cg_cfg_dist(graph, ea_start, ea_end):
    
    dist = 0
    name_start = idc.get_func_name(ea_start)
    name_end = idc.get_func_name(ea_end)
    if(name_start == name_end):
        dist = cfg_dis_cal(ea_start, ea_end)
        print("[direct return] return dist is " + str(dist))
        return dist
        

    func_cg = cg_shortest_path(graph, name_start, name_end)
    
    if(func_cg is None or len(func_cg) < 2):
        return MAX_NUM
    else:
        print("call graph len is", len(func_cg))
        print(func_cg)
        for i in range(0, len(func_cg)-1):
            print("dist is ", dist, "i = ", i)
            call_ea = get_basic_block(func_cg[i], func_cg[i+1])
            # print("call_ea: ", call_ea)
            if(i == 0):
                tmp = cfg_dis_cal(ea_start, call_ea)
                dist += tmp
                print("[i=0] dist added ",  tmp)
            elif(i+1 == len(func_cg)):
                tmp_start = idc.get_name_ea_simple(func_cg[i])
                tmp = cfg_dis_cal(tmp_start, ea_end)
                dist += tmp
                print("[i=end] dist added ", tmp)
                
            else:
                tmp_start = idc.get_name_ea_simple(func_cg[i])
                tmp = cfg_dis_cal(tmp_start, call_ea)
                dist += tmp
                print("[i=middle] dist added ", tmp)
                     
    print("return dist is " + str(dist))
    return dist
    
    
def get_all_basic_blocks():
    basic_blocks_start_address = []
    for func_ea in idautils.Functions():
        func = idaapi.get_func(func_ea)
        if not func:
            continue
        flowchart = idaapi.FlowChart(func)
        for block in flowchart:
            basic_blocks_start_address.append(block.start_ea)
    return basic_blocks_start_address
    
def write_dict_to_file(dict_to_write, filename):
    with open(filename, 'w') as f:
        for key, value in dict_to_write.items():
            f.write(f'{key}: {value}\n')
            
            
def write_dict_to_json(dict_to_write, filename):
    with open(filename, 'w') as f:
        json.dump(dict_to_write, f)



def test_all(target_addr):
    graph = generate_graph()
    addr_list = get_all_basic_blocks()
    distance_dict = dict()
    for i in addr_list:
        # print(i)
        dist = cal_cg_cfg_dist(graph, i, target_addr)
        # tmp_dict = {hex(i):dist}
        if(dist < 0xffff):
            distance_dict[i] = dist
        
    write_dict_to_json(distance_dict, "dist.json")
    for (key, value) in distance_dict.items():
        if(value < 65535):
            print(key, value)





def generate_blacklist(func_ea, target_addr_list ,all_graph):
    def get_funcsize(func):
        return func.end_ea - func.start_ea

    graph = generate_graph_func(all_graph, func_ea)
    print("func graph for " + hex(func_ea))
    print(graph)
    
    basic_blocks = []
    black_list = []
    
    if get_funcsize(idaapi.get_func(func_ea)) > 5000:
        print(hex(func_ea) + " is too big, jumping")
        return []
        
    
    func = idaapi.get_func(func_ea)
    if not func:
        return []
    flowchart = idaapi.FlowChart(func)
    for block in flowchart:
        basic_blocks.append(block.start_ea)
        black_list.append(block.start_ea)
        
    target_dict_list = []
    for item in target_addr_list:
        target_addr = {}
        target_addr["addr"] = item
        target_addr["reachable"] = []
        target_dict_list.append(target_addr)
    
    for target_dict in target_dict_list:
        target_addr =  target_dict["addr"]
        for block in basic_blocks:
            dist =  cal_cg_cfg_dist(graph, block, target_addr)
            # dist = block_can_reach_target(graph, block, target_addr, func_ea)
            if(dist < 0xffff):
                target_dict["reachable"].append(block)
                
                
    for item in target_dict_list:
        for block in item["reachable"]:
            if block in black_list:
                black_list.remove(block)
                
    print("blacklist for " + hex(func_ea))
    print(black_list)
    
    return black_list

        