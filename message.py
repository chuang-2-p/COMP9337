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


def make_cbf_upload_message(node_id, cbf_b64):
    msg = {
        "type": "cbf_upload",
        "node_id": node_id,
        "cbf_b64": cbf_b64
    }
    return json.dumps(msg).encode() + b"\n"


def make_ack_message(status, detail):
    msg = {
        "type": "ack",
        "status": status,
        "detail": detail
    }
    return json.dumps(msg).encode() + b"\n"


def make_qbf_query_message(node_id, qbf_b64):
    msg = {
        "type": "qbf_query",
        "node_id": node_id,
        "qbf_b64": qbf_b64
    }
    return json.dumps(msg).encode() + b"\n"
