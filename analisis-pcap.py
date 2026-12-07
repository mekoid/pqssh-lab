import csv
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from statistics import median


KEX = {
    "classical": "curve25519-sha256",
    "ntru": "sntrup761x25519-sha512",
    "mlkem": "mlkem768x25519-sha256",
}


def measure(path, client_ip, server_ip):
    fields = ("frame.number", "frame.time_epoch", "frame.len", "ip.src", "ssh.message_code", "ssh.kex_algorithms")
    command = ["tshark", "-r", str(path), "-Y", "tcp.port == 22", "-T", "fields"]
    for field in fields:
        command.extend(("-e", field))
    output = subprocess.check_output(command, text=True)
    frames = list(csv.reader(output.splitlines(), delimiter="\t"))

    markers = {}
    for index, (_, _, _, source, codes, _) in enumerate(frames):
        for code in codes.split(","):
            if code in {"20", "21", "30", "31"}:
                markers.setdefault((source, code), index)

    try:
        start = min(markers[(source, "20")] for source in (client_ip, server_ip))
        end = max(markers[(source, "21")] for source in (client_ip, server_ip))
        request = markers[(client_ip, "30")]
        reply = markers[(server_ip, "31")]
    except KeyError as error:
        raise ValueError(f"{path}: incomplete SSH handshake: {error}") from error
    if not start < request < reply <= end:
        raise ValueError(f"{path}: unexpected packet order")

    client_offer = frames[markers[(client_ip, "20")]][5].split(",")
    server_offer = frames[markers[(server_ip, "20")]][5].split(",")
    selected = next(name for name in client_offer if name in server_offer)
    interval = frames[start : end + 1]
    total_bytes = sum(int(frame[2]) for frame in interval)
    elapsed_ms = (Decimal(frames[end][1]) - Decimal(frames[start][1])) * 1000
    return selected, frames[start][0], frames[end][0], total_bytes, elapsed_ms


def main(directory):
    environment = (directory / "lingkungan.log").read_text().splitlines()
    client_ip = next(line.split("=", 1)[1] for line in environment if line.startswith("client="))
    server_ip = next(line.split("=", 1)[1] for line in environment if line.startswith("server="))
    with (directory / "pengukuran.tsv").open("w", newline="") as output:
        data = csv.writer(output, delimiter="\t", lineterminator="\n")
        data.writerow(("algoritma", "ulangan", "capture", "frame_awal", "frame_akhir", "byte_frame", "durasi_ms"))
        for name, algorithm in KEX.items():
            sizes = []
            timings = []
            for round_number in range(1, 6):
                relative = Path(f"{name}.pcap" if round_number == 1 else f"ulangan/{name}-{round_number}.pcap")
                selected, start, end, size, duration = measure(directory / relative, client_ip, server_ip)
                if selected != algorithm:
                    raise ValueError(f"{relative}: expected {algorithm}, negotiated {selected}")
                sizes.append(size)
                timings.append(duration)
                data.writerow((algorithm, round_number, relative, start, end, size, f"{duration:.3f}"))
            print(
                f"{algorithm}: median {median(sizes)} B, {median(timings):.3f} ms; "
                f"range {min(sizes)}–{max(sizes)} B, {min(timings):.3f}–{max(timings):.3f} ms"
            )


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("hasil"))
