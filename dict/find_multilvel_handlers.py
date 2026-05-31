from encoder_find import get_functions_referencing

import idaapi
import idautils
import idc
from collections import Counter
import ida_hexrays
import json



def find_multlevel_handlers(handlers, data_addr_case):
    data_addr_ref = {}
    for data_addr in data_addr_case:
        ref_data_list = get_functions_referencing(data_addr)
        pass


