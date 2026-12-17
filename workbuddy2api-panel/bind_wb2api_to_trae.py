#!/usr/bin/env python3
"""把 workbuddy2api 网关的全部模型注入 Trae CN 的 model_list_map。

用法:
    python3 bind_wb2api_to_trae.py          # 注入(幂等, 已存在则跳过)
    python3 bind_wb2api_to_trae.py --remove # 移除注入的条目
"""
import json
import sqlite3
import sys
import uuid

DB = "/home/czy/.config/Trae CN/User/globalStorage/state.vscdb"
GATEWAY = "http://127.0.0.1:7863/v1"
KEY = json.load(open("/home/czy/WD/workbuddy2api-panel/config.json"))["api_key"]
MARKER = "wb2api-custom"

MODELS = [
    # (name=网关模型ID原样, display_name=UI显示, multimodal)
    ("cn:auto", "GLM-Auto", False),
    ("cn:glm-5.3", "GLM-5.3", False),
    ("cn:glm-5.2", "GLM-5.2", False),
    ("cn:glm-5.1", "GLM-5.1", False),
    ("cn:glm-5.3-flash", "GLM-5.3-Flash", False),
    ("cn:glm-5v-turbo", "GLM-5V-Turbo", True),
    ("cn:deepseek-v4-flash", "DeepSeek-V4-Flash", False),
    ("cn:deepseek-v4-pro", "DeepSeek-V4-Pro", False),
    ("cn:deepseek-v4.1-flash", "DeepSeek-V4.1-Flash", False),
    ("cn:kimi-k2.6", "Kimi-K2.6", False),
    ("cn:kimi-k2.7", "Kimi-K2.7", False),
    ("cn:kimi-k2.8-preview", "Kimi-K2.8-Preview", False),
    ("cn:kimi-k3-1", "Kimi-K3.1", False),
    ("cn:hy3", "Hunyuan-3", False),
    ("cn:hy3-x", "Hunyuan-3-X", False),
    ("cn:hy4-preview", "Hunyuan-4-Preview", False),
    ("cn:hy4-preview-f", "Hunyuan-4-Preview-F", False),
    ("cn:minimax-m3", "MiniMax-M3", False),
    ("cn:minimax-m3.1-flash", "MiniMax-M3.1-Flash", False),
    ("cn:mimo-v2.6-pro", "MiMo-V2.6-Pro", False),
    ("cn:step-5-preview", "Step-5-Preview", False),
    ("cn:space-bunny", "Space-Bunny", False),
    ("cn:hunyuan-image-alpha", "Hunyuan-Image-Alpha", True),
]


def make_entry(tpl: dict, name: str, display: str, multimodal: bool) -> dict:
    e = json.loads(json.dumps(tpl))  # deepcopy
    e.update({
        "name": name,
        "display_name": display,
        "multimodal": multimodal,
        "is_default": False,
        "is_new": False,
        "is_beta": False,
        "is_preset": False,
        "provider": "openai",
        "ak": KEY,
        "sk": KEY,
        "auth_type": 0,
        "base_url": GATEWAY,
        "is_custom_base_url": True,
        "custom_model_id": str(uuid.uuid4()),
        "custom_model_type": None,
        "icon": None,
        "status": True,
        "selectable": True,
        "model_type": "reasoning_model",
        "thinking_enable": True,
        "tags": ["wb2api"],
        "max_tokens": 16000,
        "max_turn": 50,
        "prompt_max_tokens": 45000,
        "max_mode": None,
        "is_dollar_max": None,
        "is_max_default": None,
        "config_source": 1,
        "commercial_info": {"manual_usage": 0, "info": ""},
        "tob_commercial_info": None,
        "max_turns": {"default": None, "max": None},
        "context_window_size": {"max": None, "default": None},
        "region": None,
        "temperature": None,
        "top_p": None,
        "top_k": None,
        "saas_usage": {"max": None, "default": 1},
        "core_memory_enable_type": "Disable",
        "builder": None,
        "client_connect": None,
        "fee_model_level": 2,
        "feedback_group_link": None,
        "is_internal_usage_limit": None,
        "is_l4_repo_restricted": None,
        "hot_info": None,
        "enable_show_widget": None,
        "enable_todo_thought_extract": None,
        "todo_thought_extract_threshold": None,
        "reasoning_effort_options": None,
        "reasoning_effort_config": {"support_thinking": True},
    })
    return e


def is_ours(m: dict) -> bool:
    return m.get("base_url") == GATEWAY


def main(remove: bool):
    con = sqlite3.connect(DB)
    cur = con.cursor()
    rows = cur.execute(
        "SELECT key, value FROM ItemTable WHERE key LIKE '%AI.agent.model.model_list_map%'"
    ).fetchall()
    total = 0
    for key, val in rows:
        data = json.loads(val)
        changed = False
        for list_key, arr in list(data.items()):
            if not isinstance(arr, list):
                continue
            if not arr:
                continue  # 空列表没有模板可抄, 跳过
            if remove:
                n0 = len(arr)
                data[list_key] = [m for m in arr if not is_ours(m)]
                if len(data[list_key]) != n0:
                    changed = True
                continue
            ours = [m for m in arr if is_ours(m)]
            have = {m.get("name") for m in ours}
            todo = [t for t in MODELS if t[0] not in have]
            if not todo:
                continue
            tpl = arr[0]  # 以本列表第一个现有条目为模板, 保证 schema 一致
            for name, display, mm in todo:
                arr.append(make_entry(tpl, name, display, mm))
                changed = True
                total += 1
        if changed or remove:
            cur.execute(
                "UPDATE ItemTable SET value=? WHERE key=?",
                (json.dumps(data, ensure_ascii=False), key),
            )
            print(f"[{'remove' if remove else 'inject'}] {key}")
    con.commit()
    con.close()
    if remove:
        print("移除完成")
    else:
        print(f"共注入 {total} 个模型条目")


if __name__ == "__main__":
    main(remove="--remove" in sys.argv)
