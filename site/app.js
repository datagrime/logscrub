import { MAX_INPUT } from './redact.js';

const source = document.querySelector('#source');
const output = document.querySelector('#output');
const custom = document.querySelector('#custom');
const status = document.querySelector('#status');
const scrub = document.querySelector('#scrub');
const copy = document.querySelector('#copy');
const clear = document.querySelector('#clear');
let running;
let timer;

function stop() {
  running?.terminate();
  running = undefined;
  clearTimeout(timer);
  scrub.disabled = !source.value.length;
}

function resetResult() {
  stop();
  output.value = '';
  copy.disabled = true;
  status.textContent = '';
}

function clearAll() {
  source.value = custom.value = '';
  resetResult();
}

source.addEventListener('input', resetResult);
custom.addEventListener('input', resetResult);
clear.addEventListener('click', () => {
  clearAll();
  status.textContent = 'Cleared.';
  source.focus();
});
window.addEventListener('pageshow', clearAll);
window.addEventListener('pagehide', clearAll);

scrub.addEventListener('click', () => {
  resetResult();
  const input = source.value;
  if (!input) return;
  if (input.length > MAX_INPUT) {
    status.textContent = 'Input exceeds 1,048,576 characters. Split the log into smaller chunks.';
    return;
  }
  const fail = () => {
    stop();
    status.textContent = 'Could not scrub this input. Try a smaller chunk or fewer custom entries.';
  };
  try {
    const worker = new Worker('/worker.js', { type: 'module' });
    running = worker;
    scrub.disabled = true;
    status.textContent = 'Scrubbing locally…';
    worker.onmessage = ({ data }) => {
      if (running !== worker) return;
      stop();
      if (data.error) {
        status.textContent = data.error;
        return;
      }
      const { text, count } = data.result;
      output.value = text;
      copy.disabled = !text;
      status.textContent = count
        ? `${count} ${count === 1 ? 'redaction' : 'redactions'}. Review the result before sharing.`
        : 'No matches found. Review the result before sharing.';
    };
    worker.onerror = () => { if (running === worker) fail(); };
    timer = setTimeout(fail, 5000);
    worker.postMessage({ input, custom: custom.value });
  } catch {
    fail();
  }
});

copy.addEventListener('click', async () => {
  const text = output.value;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (output.value === text) status.textContent = 'Scrubbed log copied.';
  } catch {
    if (output.value !== text) return;
    output.focus();
    output.select();
    status.textContent = 'Clipboard access unavailable. Copy the selected text manually.';
  }
});