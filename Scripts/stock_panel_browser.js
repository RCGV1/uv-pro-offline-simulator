"use strict";

const lcd = document.querySelector("#lcd");
const placeholder = document.querySelector("#display-placeholder");
const status = document.querySelector("#status");
const feedback = document.querySelector("#feedback");
const rfStatus = document.querySelector("#rf");
const bleStatus = document.querySelector("#ble");
const gatt = document.querySelector("#gatt");
const gattServices = document.querySelector("#gatt-services");
const virtualPtt = document.querySelector("#virtual-ptt");
const testCarrier = document.querySelector("#test-carrier");
const buttons = [...document.querySelectorAll("button")];
document.querySelector("#port").textContent = location.port;

let panel;
let pending;
let submitting = false;
let renderedServices = "";

function commandFor(button) {
  const rf = panel?.virtualRF;
  if (button === virtualPtt) return rf && (rf.handset === "tx" ? "rf-ptt-off" : "rf-ptt-on");
  if (button === testCarrier) return rf && (rf.peer === "tx" ? "rf-peer-off" : "rf-peer-on");
  const eligible = new Set([...panel.keys, ...(panel.rawKeys ?? []).map(key => "raw-" + key)]);
  if (panel.canAdvanceClock) eligible.add("advance");
  if (panel.canInspectGatt) eligible.add("inspect-gatt");
  if (panel.canConnectVirtualPeer) eligible.add("connect-peer");
  return button.dataset.command.split(" ").find(command => eligible.has(command));
}

function render() {
  const screen = panel?.png ? "data:image/png;base64," + panel.png : "";
  if (screen && lcd.getAttribute("src") !== screen) lcd.src = screen;
  lcd.hidden = !screen;
  placeholder.hidden = Boolean(screen);
  const message = panel?.status ?? "Connection lost. Reconnecting…";
  if (status.textContent !== message) status.textContent = message;
  bleStatus.hidden = panel?.virtualLEPeerConnected !== true;
  const services = panel?.services ?? [];
  const serviceKey = services.map(service => `${service.startHandle}:${service.uuid}`).join(",");
  if (renderedServices !== serviceKey) {
    renderedServices = serviceKey;
    gattServices.replaceChildren(...services.map(service => {
      const entry = document.createElement("li");
      entry.textContent = `${service.uuid} · Handles ${service.startHandle}–${service.endHandle}`;
      return entry;
    }));
  }
  gatt.hidden = services.length === 0;
  const rf = panel?.virtualRF;
  rfStatus.hidden = !rf?.channelHz;
  if (rf?.channelHz) {
    rfStatus.textContent = `Virtual RF · ${rf.handset.toUpperCase()} · ${(rf.channelHz / 1e6).toFixed(5)} MHz`;
  }
  virtualPtt.textContent = rf?.handset === "tx" ? "Stop virtual TX" : "Start virtual TX";
  testCarrier.textContent = rf?.peer === "tx" ? "Stop test carrier" : "Send test carrier";
  for (const button of buttons) {
    button.disabled = !panel || panel.busy || submitting || Boolean(pending) || !commandFor(button);
  }
}

async function request(path, options) {
  const response = await fetch(path, { signal: AbortSignal.timeout(2500), ...options });
  const report = await response.json();
  if (!response.ok) throw new Error(report.status || `Simulator returned HTTP ${response.status}.`);
  return report;
}

async function refresh() {
  try {
    panel = await request("/v1/panel");
    if (pending) {
      try {
        const result = await request("/v1/key-result/" + pending);
        if (result.outcome !== "pending") {
          if (result.outcome !== "completed") {
            feedback.textContent = result.panel?.status ?? `Command ${result.outcome}.`;
          }
          pending = undefined;
        }
      } catch {
        feedback.textContent = "Command result unavailable. Check the LCD before pressing again.";
        pending = undefined;
      }
    }
  } catch {
    panel = undefined;
  }
  render();
  setTimeout(refresh, panel?.busy || pending ? 220 : 500);
}

async function press(button) {
  if (!panel || panel.busy || submitting || pending) return;
  const key = commandFor(button);
  if (!key) return;
  const { revision, instance } = panel;
  submitting = true;
  feedback.textContent = "";
  render();
  try {
    const report = await request("/v1/key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, revision, instance }),
    });
    pending = report.commandId;
  } catch (error) {
    feedback.textContent = error instanceof TypeError || error.name === "TimeoutError"
      ? "Check the LCD before pressing again. Delivery is unknown."
      : error.message;
  } finally {
    submitting = false;
    render();
  }
}

for (const button of buttons) button.addEventListener("click", () => press(button));
refresh();
