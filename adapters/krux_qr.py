"""Shows every QR sequence to Krux's own scanner and prints what the device does.

The adapter follows the scan as the device runs it. QRCodeCapture.qr_capture_loop(), in
src/krux/pages/qr_capture.py, hands each frame the camera read to QRPartParser.parse(),
leaves the loop when is_complete() says so and passes the result through
qr_str_to_bytes(). Home.sign_psbt(), in src/krux/pages/home_pages/home.py, gives it to
PSBTSigner, which krux_adapter.py follows to the signature. An exception at any point
is caught by the menu the scan was started from (Menu._clicked_item in
src/krux/pages/__init__.py), which shows "Error:" with the exception and comes back to
the menu.

UR frames are read by the native module the firmware uses, selfcustody/cUR, built for
the host. Where it is not installed the UR cases are not run.

Usage: python -I adapters/krux_qr.py <krux checkout> <qr-cases dir>
       python -I adapters/krux_qr.py --corpus <krux checkout> <cases dir> results/krux-develop.json
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the modules next to this file

import krux_adapter
import qrscan


def prepare(checkout: Path):
    review = krux_adapter.load(checkout)

    from embit.psbt import PSBT
    from krux.pages.qr_capture import qr_str_to_bytes
    from krux.qr import FORMAT_NONE, FORMAT_PMOFN, QRPartParser

    def scan(case):
        parser = QRPartParser()
        try:
            for frame in case["frames"]:
                parser.parse(frame)  # the camera gives the text of the QR code as a str
                if parser.is_complete():
                    break
            if not parser.is_complete():
                return {"outcome": "incomplete"}
            data, qr_format = qr_str_to_bytes(parser.result()), parser.format
        except ImportError:
            return {"outcome": "not run", "detail": "needs the native UR module"}
        except Exception as e:
            return {"outcome": "stopped", "detail": "Error: %r" % e}

        qr_format = FORMAT_PMOFN if qr_format == FORMAT_NONE else qr_format  # as Home.sign_psbt
        seen = {}
        result = review(qrscan.corpus_case(case), scanned=(data, qr_format),
                        loaded=lambda signer: seen.update(psbt=signer.psbt.serialize()))
        if "psbt" not in seen:
            # PSBTSigner raised: the menu shows the error and no review opens
            return {"outcome": "stopped", "detail": "Error: " + result["detail"]}
        return {"outcome": "complete", "payload": qrscan.payload_name(case, seen["psbt"], PSBT.parse),
                "review": result}

    return scan


if __name__ == "__main__":
    qrscan.main(prepare, __file__)
