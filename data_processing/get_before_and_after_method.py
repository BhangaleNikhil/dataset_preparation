import json
from typing import List,Union
import numpy as np

def get_changes_method(code:str,start_line:int,end_line:int,signature:str|None=None) ->str:

    code_lines = code.split("\n")
    n_lines = len(code_lines)
    end = min(n_lines,end_line+1)

    return "\n".join(code_lines[start_line:end])

def get_before_and_after_method(before_code:str,after_code:str,method_change:str|None,diff:dict):
    method_change_data = []
    if method_change:
        method_change = json.loads(method_change)

    if isinstance(method_change, list):
        for change_data in method_change:
            method_change_data.append(json.loads(change_data))

    added_lines = [int(added[0]) for added in diff.get("added",[])]
    deleted_lines = [int(deleted[0]) for deleted in diff.get("deleted",[])]

    before_methods = []
    after_methods = []
    if method_change_data:
        for data in method_change_data:
            start_line =  data.get("start_line") if data else min(min(added_lines),min(deleted_lines))
            end_line =  data.get("end_line") if data else max(max(deleted_lines),max(added_lines))
            before_methods.append(get_changes_method(code=before_code,start_line=int(start_line),end_line=int(end_line),signature=data.get("signature","")))
            after_methods.append(get_changes_method(code=after_code,start_line=int(start_line),end_line=int(end_line),signature=data.get("signature","")))
    else:
        if added_lines and deleted_lines:
            start_line = min(min(deleted_lines),min(added_lines))
            end_line = max(max(added_lines),max(deleted_lines))
        elif added_lines and not deleted_lines:
            start_line = min(added_lines)
            end_line = max(added_lines)
        elif not added_lines and deleted_lines:
            start_line = min(deleted_lines)
            end_line = max(deleted_lines)
        else:
            start_line = 0
            end_line = min(len(after_code),len(before_code))

        before_methods.append(get_changes_method(code=before_code,start_line=int(start_line),end_line=int(end_line)))
        after_methods.append(get_changes_method(code=after_code,start_line=int(start_line),end_line=int(end_line)))


    return "\n".join(before_methods).strip() if before_methods else "","\n".join(after_methods).strip() if after_methods else ""