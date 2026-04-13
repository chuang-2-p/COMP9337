import json


def make_share_message(node_id, ephid_hash, share_index, share_values, dh_public_key):
    msg = {
        "type": "share",
        "node_id": node_id,
        "ephid_hash": ephid_hash,
        "share_index": share_index,
        "share_values": share_values,
        "dh_public_key": dh_public_key
    }
    return json.dumps(msg).encode()


def parse_message(data):
    return json.loads(data.decode())