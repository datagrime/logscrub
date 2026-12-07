import { redact } from './redact.js';

self.onmessage = ({ data: { input, custom } }) => {
  try {
    self.postMessage({ result: redact(input, custom) });
  } catch (error) {
    self.postMessage({ error: error instanceof Error && error.message.startsWith('Input is too large')
      ? 'Input is too large. Split the log into smaller chunks.'
      : 'Could not scrub this input. Try a smaller chunk or fewer custom entries.' });
  }
};