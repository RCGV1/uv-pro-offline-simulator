"""Correlate a stock DSP ACK-store observation with one outstanding native send."""


def apply_voice_ack(runtime, *, message_id, payload, ack_before, ack_after, store_pc, ack_address):
    cpu = runtime.cpu
    history = runtime.reference_dsp_peer_acks
    sends = runtime.reference_dsp_send_messages
    i = len(history)
    if (not runtime.reference_dsp_captured_load_success or runtime.reference_dsp_host_selected_ack
            or i >= 2 or len(sends) != i + 1 or cpu._fault or cpu.frame_stack
            or cpu.dsp_event_gate is None or cpu.dsp_event_gate.word != 1 or cpu.read(0xddbe) != 1):
        raise ValueError("DSP ACK requires a captured native load and one outstanding send")
    if (store_pc != (0x04ef, 0x04dc)[i] or ack_address != 0xffe001 or type(message_id) is not int
            or message_id != (0x2001, 0x1026)[i] or type(payload) is not tuple or len(payload) != 4
            or any(type(x) is not int or not 0 <= x <= 0xffff for x in (*payload, ack_before, ack_after))
            or ack_after != ((ack_before + 1) & 0xffff)
            or i and ack_before != history[-1]["dspAckAfter"]):
        raise ValueError("unmatched DSP ACK observation or discontinuous capture sequence")
    send = sends[-1]
    ack, sent = (cpu.read(a) for a in (0xde69, 0xde88))
    if (not send.get("capturedInflightLoad") or not send.get("originalFunctionReturned")
            or send["returnedNativeAL"] != 1 or send["nativeEventWrite"] != (0xfaff, 0x10bdb, message_id)
            or send["nativeMailboxWords"] != payload
            or tuple(cpu.read(a) for a in range(0xde6e, 0xde72)) != payload
            or send["nativeSequenceWordsBefore"] != (ack, ack)
            or send["nativeSequenceWordsAfter"] != (ack, sent) or sent != ((ack + 1) & 0xffff)
            or i and history[-1]["nativeAckAfter"] != ack):
        raise ValueError("DSP ACK does not match the current native mailbox and send generation")
    # The independent simulator has its own startup traffic. Map the observed
    # one-message increment, never its absolute counter or a success Boolean.
    cpu.write(0xde69, sent)
    row = {"messageID": message_id, "payload": payload, "nativeAckBefore": ack,
        "nativeAckAfter": sent, "dspAckBefore": ack_before, "dspAckAfter": ack_after,
        "epochOffset": (ack_before - ack) & 0xffff, "dspStorePC": store_pc,
        "hardwareTimingVerified": False}
    history.append(row)
    return dict(row)


def exchange_voice_message(runtime, peer_send):
    from kalsim_postload_protocol import validate_ack
    ordinal = len(runtime.reference_dsp_peer_acks)
    if ordinal >= 2 or len(runtime.reference_dsp_send_messages) != ordinal + 1:
        raise ValueError("no new outbound native voice message")
    send = runtime.reference_dsp_send_messages[-1]
    if not send["returnedNativeAL"] or send["nativeEventWrite"] is None:
        raise ValueError("native controller did not signal a DSP message")
    mid, words = send["nativeEventWrite"][2], send["nativeMailboxWords"]
    observed = peer_send(mid, words)
    prior = runtime.reference_dsp_peer_acks[-1]["dspAckAfter"] if ordinal else None
    validate_ack(observed, {"id": mid, "payload": list(words)}, ordinal, prior)
    return apply_voice_ack(runtime, message_id=mid, payload=tuple(observed["payload"]),
        ack_before=observed["ackBefore"], ack_after=observed["ackAfter"],
        store_pc=observed["storePC"], ack_address=observed["ackAddress"])
