"""One network-isolated Kalsim session for the measured four-frame voice sequence.

Use `with KalsimVoiceContinuationClient() as dsp`, then call `dsp.send(id, words)`
only after each native write. The third request belongs to the first port-4
connector, not a guest send wrapper or Kalsim's earlier simulated startup event.
The first two replies retain the old schema. Additional replies carry
`observation`: handler entry, outbound stores and their separate MCU ACK
epoch, and (only on the fourth reply) the bounded pre-fault stop. No native
counter is advanced. The simulated port waits are not hardware timings.

Reproduce both live profiles from the repository root:
UVPRO_LIVE_KALSIM=1 PYTHONPATH=Scripts:Tests/AnalysisToolsTests \
  .local/analysis-venv/bin/python -B -m unittest test_kalsim_voice_continuation test_kalsim_postload_client
"""

from kalsim_postload_client import KalsimPostloadClient
from kalsim_voice_continuation_protocol import request, validate_voice_ack


class KalsimVoiceContinuationClient(KalsimPostloadClient):
    _worker_args = ("--voice-continuation",)
    _request = staticmethod(request)

    def __init__(self):
        super().__init__()
        self._outgoing_after = 3  # Captured boot-store and nested startup MCU ACKs.

    def _validate_ack(self, row, sent, ordinal, prior_after):
        validate_voice_ack(row, sent, ordinal, prior_after, self._outgoing_after)
        if ordinal >= 2:
            self._outgoing_after = row["observation"]["outgoingAckAfter"]
        return row
