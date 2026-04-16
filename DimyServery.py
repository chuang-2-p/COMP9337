import socket
import threading
import json
from datetime import datetime

from bloom_utils import BloomFilter
from message import parse_message, make_ack_message


SERVER_HOST = "0.0.0.0"
SERVER_PORT = 55000

cbf_storage = {}
storage_lock = threading.Lock()


def count_overlap_bits(bf_a, bf_b):
    overlap = 0
    for i in range(bf_a.byte_len):
        overlap += bin(bf_a.bits[i] & bf_b.bits[i]).count("1")
    return overlap


def handle_client(conn, addr):
    try:
        recv_buf = b""
        while b"\n" not in recv_buf:
            chunk = conn.recv(4096)
            if not chunk:
                break
            recv_buf += chunk

        if not recv_buf:
            return

        line = recv_buf.split(b"\n", 1)[0]
        msg = parse_message(line)

        msg_type = msg.get("type")

        if msg_type == "cbf_upload":
            node_id = msg.get("node_id", "unknown")
            cbf_b64 = msg.get("cbf_b64", "")
            cbf = BloomFilter.from_base64(cbf_b64)

            with storage_lock:
                cbf_storage[node_id] = {
                    "cbf": cbf,
                    "uploaded_at": datetime.now().isoformat(timespec="seconds")
                }
                total = len(cbf_storage)

            print(f"[{addr[0]}:{addr[1]}] received CBF from {node_id}")
            print(f"stored positive CBF count = {total}")
            conn.sendall(make_ack_message("ok", "CBF upload successful"))
            return

        if msg_type == "qbf_query":
            node_id = msg.get("node_id", "unknown")
            qbf_b64 = msg.get("qbf_b64", "")
            qbf = BloomFilter.from_base64(qbf_b64)

            best_match_node = None
            best_overlap = 0

            with storage_lock:
                for positive_node_id, info in cbf_storage.items():
                    overlap = count_overlap_bits(qbf, info["cbf"])
                    if overlap > best_overlap:
                        best_overlap = overlap
                        best_match_node = positive_node_id

            is_match = best_overlap > 0

            print(f"[{addr[0]}:{addr[1]}] Task 10-C: QBF-CBF matching for {node_id}")
            print(f"best overlap bits = {best_overlap}")
            if is_match:
                print(f"risk result = MATCH, matched positive node = {best_match_node}")
            else:
                print("risk result = NO MATCH")

            result = {
                "type": "risk_result",
                "node_id": node_id,
                "match": is_match,
                "matched_node_id": best_match_node,
                "overlap_bits": best_overlap
            }
            conn.sendall((json.dumps(result) + "\n").encode())
            return

        conn.sendall(make_ack_message("error", "unsupported message type"))
    except Exception as ex:
        conn.sendall(make_ack_message("error", str(ex)))
    finally:
        conn.close()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((SERVER_HOST, SERVER_PORT))
        server.listen(8)

        print(f"DIMY backend server listening on {SERVER_HOST}:{SERVER_PORT}")
        while True:
            conn, addr = server.accept()
            worker = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            worker.start()


if __name__ == "__main__":
    main()
