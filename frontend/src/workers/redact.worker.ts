import { redactAnalysis } from "../redact";
import type { Analysis } from "../types";

self.onmessage = (message: MessageEvent<Analysis>) => {
  self.postMessage(redactAnalysis(message.data));
};
