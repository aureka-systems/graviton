const { invoke } = window.__TAURI__.core;
const out = document.getElementById("out");

async function show(label, action) {
  out.textContent = `${label} …`;
  try {
    out.textContent = await action();
  } catch (e) {
    out.textContent = `Failed: ${e.message ?? e}`;
  }
}

const plugin = async (command) => (await invoke(`plugin:graviton|${command}`)).value;
const on = (id, label, action) =>
  document.getElementById(id).addEventListener("click", () => show(label, action));

on("checks", "Running checks", async () => {
  const steps = await invoke("run_checks");
  return steps.map(([name, ok, detail, ms]) => `${ok ? "✓" : "✗"} ${name} (${ms} ms)\n   ${detail}`).join("\n");
});
on("pick", "Waiting for the folder picker", () => plugin("pickFolder"));
on("backup", "Scheduling", () => plugin("startBackup"));
on("verify", "Restoring", () => plugin("verify"));
on("log", "Reading", () => plugin("log"));
