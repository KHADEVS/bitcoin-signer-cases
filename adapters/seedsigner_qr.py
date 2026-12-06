"""Shows every QR sequence to SeedSigner's own scanner and prints what the device does.

The adapter follows the scan as the device runs it. ScanScreen._run(), in
seedsigner/gui/screens/scan_screens.py, hands each frame the camera read to
DecodeQR.add_data() as bytes and leaves the loop on COMPLETE or INVALID. ScanView.run(),
in seedsigner/views/scan_views.py, then asks the decoder for the PSBT and opens the
signing flow, which seedsigner_adapter.py follows to the signature. An exception at any
point reaches the Controller's main loop, which shows its error screen and goes back to
the main menu.

pyzbar reads the QR code out of the camera image. It is replaced by an empty module, and
the frames are given as the text it would have read.

Usage: python -I adapters/seedsigner_qr.py <seedsigner checkout> <qr-cases dir>
       python -I adapters/seedsigner_qr.py --corpus <seedsigner checkout> <cases dir> results/seedsigner-dev.json
Needs embit and urtypes at the versions SeedSigner pins in requirements.txt.
"""

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the modules next to this file

import qrscan
import seedsigner_adapter


def prepare(checkout: Path):
    review = seedsigner_adapter.load(checkout)

    pyzbar = types.ModuleType("pyzbar")
    pyzbar.pyzbar = types.ModuleType("pyzbar.pyzbar")
    pyzbar.pyzbar.ZBarSymbol = None
    sys.modules.update({"pyzbar": pyzbar, "pyzbar.pyzbar": pyzbar.pyzbar})

    from embit.psbt import PSBT
    from seedsigner.models.decode_qr import DecodeQR, DecodeQRStatus

    def scan(case):
        decoder = DecodeQR()
        status = None
        try:
            for frame in case["frames"]:
                status = decoder.add_data(frame.encode())
                if status in (DecodeQRStatus.COMPLETE, DecodeQRStatus.INVALID):
                    break
            if decoder.is_complete:
                if not decoder.is_psbt:
                    return {"outcome": "stopped", "detail": "read as %s, not as a transaction" % decoder.qr_type}
                psbt = decoder.get_psbt()
                if not psbt:
                    # PSBTSelectSeedView raises when the scan left it no transaction
                    return {"outcome": "stopped", "detail": "error screen: No transaction currently loaded"}
            elif decoder.is_invalid:
                return {"outcome": "stopped", "detail": "warning screen: Unknown QR Type"}
            elif status == DecodeQRStatus.INVALID:
                return {"outcome": "stopped", "detail": "back to the main menu, no message"}
            else:
                return {"outcome": "incomplete"}
        except Exception as e:
            detail = type(e).__name__ + (": %s" % e if str(e) else "")
            return {"outcome": "stopped", "detail": "error screen: " + detail}

        name = qrscan.payload_name(case, psbt.serialize(), PSBT.parse)
        return {"outcome": "complete", "payload": name, "review": review(qrscan.corpus_case(case), psbt)}

    return scan


if __name__ == "__main__":
    qrscan.main(prepare, __file__)
