import sys
import time
import socket
import random
import threading
from bloom_utils import BloomFilter
from crypto_utils import (
    generate_ephid,
    ephid_to_hex,
    sha256_hex,
    generate_dh_keypair,
    compute_shared_secret,
    compute_encid
)
from secret_sharing_utils import split_secret, reconstruct_secret
from message import (
    make_share_message,
    parse_message,
    make_cbf_upload_message,
    make_qbf_query_message
)
from config import SHARE_INTERVAL


def validate_args(t, k, n, p):
    valid_t = [15, 18, 21, 24, 27, 30]
    valid_p = [30, 40, 50, 60, 70]

    if t not in valid_t:
        print("Error: t must be one of 15, 18, 21, 24, 27, 30")
        return False

    if k < 3:
        print("Error: k must be at least 3")
        return False

    if n < 5:
        print("Error: n must be at least 5")
        return False

    if k >= n:
        print("Error: k must be less than n")
        return False

    if p not in valid_p:
        print("Error: p must be one of 30, 40, 50, 60, 70")
        return False

    return True


def broadcast_shares(node_id, ephid_hash, shares, peer_port, dh_public_key):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    print()
    print("Task 3")
    print("start broadcasting shares")

    while True:
        for x, y_list in shares:
            msg = make_share_message(node_id, ephid_hash, x, y_list, dh_public_key)
            sock.sendto(msg, ("127.0.0.1", peer_port))
            print(f"sent share {x} to port {peer_port}")
            time.sleep(SHARE_INTERVAL)


def combine_all_dbfs(dbf_list):
    merged = BloomFilter()
    for dbf in dbf_list:
        merged.merge_from(dbf)
    return merged


def rotate_dbf_worker(t, dbf_state, dbf_lock, stop_event):
    interval = t * 6
    while not stop_event.wait(interval):
        with dbf_lock:
            dbf_state.append(BloomFilter())
            if len(dbf_state) > 6:
                dbf_state.pop(0)
            count = len(dbf_state)

        print()
        print("Task 7-B")
        print(f"new DBF created after {interval} seconds, total DBFs stored = {count}")


def generate_qbf_worker(
    t,
    dbf_state,
    dbf_lock,
    cbf_uploaded_event,
    stop_event,
    server_ip,
    server_port,
    node_id
):
    dt_seconds = t * 6 * 6
    while not stop_event.wait(dt_seconds):
        if cbf_uploaded_event.is_set():
            print()
            print("Task 9")
            print("CBF already uploaded, stop generating QBFs")
            return

        with dbf_lock:
            qbf = combine_all_dbfs(dbf_state)
            dbf_count = len(dbf_state)
            set_bits = qbf.count_set_bits()

        print()
        print("Task 8")
        print(f"QBF generated from {dbf_count} DBF(s)")
        print(f"QBF set bits count = {set_bits}")
        print(f"QBF first set bits = {qbf.get_first_set_bits()}")

        print()
        print("Task 10-A")
        print("sending QBF to backend server")
        ok, result = query_qbf_risk(server_ip, server_port, node_id, qbf)
        if not ok:
            print(f"QBF query failed: {result.get('detail', 'unknown error')}")
            continue

        print()
        print("Task 10-B")
        if result.get("match"):
            print("Risk analysis result: MATCHED (close contact with positive case)")
            print(f"matched positive node = {result.get('matched_node_id', 'unknown')}")
            print(f"overlap bits = {result.get('overlap_bits', 0)}")
        else:
            print("Risk analysis result: NO MATCH")
            print(f"overlap bits = {result.get('overlap_bits', 0)}")


def upload_cbf_to_server(server_ip, server_port, node_id, cbf):
    payload = make_cbf_upload_message(node_id, cbf.to_base64())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect((server_ip, server_port))
        sock.sendall(payload)

        recv_buf = b""
        while b"\n" not in recv_buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            recv_buf += chunk

    if not recv_buf:
        return False, "no response from server"

    response_line = recv_buf.split(b"\n", 1)[0]
    response = parse_message(response_line)
    if response.get("type") == "ack" and response.get("status") == "ok":
        return True, response.get("detail", "uploaded")
    return False, response.get("detail", "upload failed")


def query_qbf_risk(server_ip, server_port, node_id, qbf):
    payload = make_qbf_query_message(node_id, qbf.to_base64())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect((server_ip, server_port))
        sock.sendall(payload)

        recv_buf = b""
        while b"\n" not in recv_buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            recv_buf += chunk

    if not recv_buf:
        return False, {"detail": "no response from server"}

    response_line = recv_buf.split(b"\n", 1)[0]
    response = parse_message(response_line)
    if response.get("type") != "risk_result":
        return False, {"detail": "unexpected response type"}
    return True, response


def positive_report_worker(node_id, server_ip, server_port, dbf_state, dbf_lock, cbf_uploaded_event):
    while True:
        user_input = input().strip().lower()
        if user_input != "positive":
            continue

        with dbf_lock:
            cbf = combine_all_dbfs(dbf_state)
            dbf_count = len(dbf_state)
            set_bits = cbf.count_set_bits()

        print()
        print("Task 9")
        print("positive report triggered")
        print(f"CBF built from {dbf_count} DBF(s)")
        print(f"CBF set bits count = {set_bits}")

        ok, detail = upload_cbf_to_server(server_ip, server_port, node_id, cbf)
        if ok:
            cbf_uploaded_event.set()
            print(f"server confirmation received: {detail}")
        else:
            print(f"CBF upload failed: {detail}")


def receive_shares(
    node_id,
    p,
    k,
    listen_port,
    received_shares,
    reconstructed_hashes,
    private_key,
    dbf_state,
    dbf_lock
):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", listen_port))

    print()
    print("Task 4")
    print(f"start receiving shares on port {listen_port}")

    while True:
        data, addr = sock.recvfrom(65535)
        msg = parse_message(data)

        if msg["type"] != "share":
            continue

        sender_id = msg["node_id"]

        if sender_id == node_id:
            continue

        r = random.randint(1, 100)
        if r <= p:
            print(f"dropped share {msg['share_index']} from {sender_id}")
            continue

        ephid_hash = msg["ephid_hash"]

        if ephid_hash not in received_shares:
            received_shares[ephid_hash] = {
                "shares": {},
                "dh_public_key": msg["dh_public_key"],
                "sender_id": sender_id
            }

        share_index = msg["share_index"]
        share_values = msg["share_values"]

        if share_index not in received_shares[ephid_hash]["shares"]:
            received_shares[ephid_hash]["shares"][share_index] = share_values
            count = len(received_shares[ephid_hash]["shares"])
            print(f"received share {share_index} from {sender_id}, total = {count}")

            if count >= k and ephid_hash not in reconstructed_hashes:
                print()
                print("Task 5")
                print(f"enough shares received for {ephid_hash}")

                recovered_ephid = reconstruct_secret(received_shares[ephid_hash]["shares"], k)
                recovered_hash = sha256_hex(recovered_ephid)

                print(f"recovered EphID = {ephid_to_hex(recovered_ephid)}")
                print(f"recovered SHA256 = {recovered_hash}")

                if recovered_hash == ephid_hash:
                    print("hash check passed")

                    peer_public_key = received_shares[ephid_hash]["dh_public_key"]
                    shared_secret = compute_shared_secret(peer_public_key, private_key)
                    encid = compute_encid(shared_secret, recovered_ephid)

                    print()
                    print("Task 6")
                    print(f"peer public key = {peer_public_key}")
                    print(f"shared secret = {shared_secret}")

                    print()
                    print("Task 7")
                    print(f"EncID = {encid}")

                    with dbf_lock:
                        current_dbf = dbf_state[-1]
                        positions = current_dbf.add(encid)
                        dbf_count = len(dbf_state)

                    print()
                    print("Task 7-A")
                    print("EncID added to DBF")
                    print(f"active DBF count = {dbf_count}")
                    print(f"positions = {positions}")
                    print(f"active DBF set bits count = {current_dbf.count_set_bits()}")
                    print(f"active DBF first set bits = {current_dbf.get_first_set_bits()}")

                else:
                    print("hash check failed")

                reconstructed_hashes.add(ephid_hash)


def main():
    if len(sys.argv) != 9:
        print("Usage: python3 Dimy.py [t] [k] [n] [p] [Server_IP] [Server_Port] [listen_port] [peer_port]")
        return

    try:
        t = int(sys.argv[1])
        k = int(sys.argv[2])
        n = int(sys.argv[3])
        p = int(sys.argv[4])
        server_ip = sys.argv[5]
        server_port = int(sys.argv[6])
        listen_port = int(sys.argv[7])
        peer_port = int(sys.argv[8])
    except ValueError:
        print("Error: invalid argument type")
        return

    if not validate_args(t, k, n, p):
        return

    node_id = f"node_{int(time.time())}_{random.randint(100, 999)}"
    received_shares = {}
    reconstructed_hashes = set()
    dbf_state = [BloomFilter()]
    dbf_lock = threading.Lock()
    stop_event = threading.Event()
    cbf_uploaded_event = threading.Event()

    private_key, public_key = generate_dh_keypair()

    print("DIMY node started")
    print(f"node id = {node_id}")
    print(f"t = {t}")
    print(f"k = {k}")
    print(f"n = {n}")
    print(f"p = {p}")
    print(f"server ip = {server_ip}")
    print(f"server port = {server_port}")
    print(f"listen port = {listen_port}")
    print(f"peer port = {peer_port}")
    print(f"dh public key = {public_key}")
    print("Type 'positive' then Enter to upload CBF (Task 9)")

    ephid = generate_ephid()
    ephid_hash = sha256_hex(ephid)

    print()
    print("Task 1")
    print(f"EphID = {ephid_to_hex(ephid)}")
    print(f"length = {len(ephid)} bytes")
    print(f"sha256 = {ephid_hash}")

    shares = split_secret(ephid, k, n)

    print()
    print("Task 2")
    print(f"total shares = {len(shares)}")

    for x, y_list in shares:
        print(f"share {x}: {y_list[:8]} ... total {len(y_list)} values")

    recv_thread = threading.Thread(
        target=receive_shares,
        args=(
            node_id,
            p,
            k,
            listen_port,
            received_shares,
            reconstructed_hashes,
            private_key,
            dbf_state,
            dbf_lock
        )
    )
    recv_thread.daemon = True
    recv_thread.start()

    rotate_thread = threading.Thread(
        target=rotate_dbf_worker,
        args=(t, dbf_state, dbf_lock, stop_event),
        daemon=True
    )
    rotate_thread.start()

    qbf_thread = threading.Thread(
        target=generate_qbf_worker,
        args=(
            t,
            dbf_state,
            dbf_lock,
            cbf_uploaded_event,
            stop_event,
            server_ip,
            server_port,
            node_id
        ),
        daemon=True
    )
    qbf_thread.start()

    positive_thread = threading.Thread(
        target=positive_report_worker,
        args=(node_id, server_ip, server_port, dbf_state, dbf_lock, cbf_uploaded_event),
        daemon=True
    )
    positive_thread.start()

    broadcast_thread = threading.Thread(
        target=broadcast_shares,
        args=(node_id, ephid_hash, shares, peer_port, public_key),
        daemon=True
    )
    broadcast_thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_event.set()
        print("\nNode stopped.")


if __name__ == "__main__":
    main()
