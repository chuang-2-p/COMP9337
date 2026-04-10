import sys
import time
import socket
import random
import threading

from crypto_utils import generate_ephid, ephid_to_hex, sha256_hex
from secret_sharing_utils import split_secret, reconstruct_secret
from message import make_share_message, parse_message
from config import SHARE_INTERVAL


def validate_args(t, k, n, p):
    valid_t = [15, 18, 21, 24, 27, 30]
    valid_p = [0, 10, 30, 40, 50, 60, 70]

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


def broadcast_shares(node_id, ephid_hash, shares, peer_port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    print()
    print("Task 3")
    print("start broadcasting shares")

    while True:
        for x, y_list in shares:
            msg = make_share_message(node_id, ephid_hash, x, y_list)
            sock.sendto(msg, ("127.0.0.1", peer_port))
            print(f"sent share {x} to port {peer_port}")
            time.sleep(SHARE_INTERVAL)


def receive_shares(node_id, p, k, listen_port, received_shares, reconstructed_hashes):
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
            received_shares[ephid_hash] = {}

        share_index = msg["share_index"]
        share_values = msg["share_values"]

        if share_index not in received_shares[ephid_hash]:
            received_shares[ephid_hash][share_index] = share_values
            count = len(received_shares[ephid_hash])
            print(f"received share {share_index} from {sender_id}, total = {count}")

            if count >= k and ephid_hash not in reconstructed_hashes:
                print()
                print("Task 5")
                print(f"enough shares received for {ephid_hash}")

                recovered_ephid = reconstruct_secret(received_shares[ephid_hash], k)
                recovered_hash = sha256_hex(recovered_ephid)

                print(f"recovered EphID = {ephid_to_hex(recovered_ephid)}")
                print(f"recovered SHA256 = {recovered_hash}")

                if recovered_hash == ephid_hash:
                    print("hash check passed")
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
        args=(node_id, p, k, listen_port, received_shares, reconstructed_hashes)
    )
    recv_thread.daemon = True
    recv_thread.start()

    broadcast_shares(node_id, ephid_hash, shares, peer_port)


if __name__ == "__main__":
    main()