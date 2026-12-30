import * as nanoWebNs from "nanocurrency-web";

type NanoWebApi = {
  wallet: typeof nanoWebNs.wallet;
  block: typeof nanoWebNs.block;
  tools: typeof nanoWebNs.tools;
};

// Handle both native Node ESM (CJS default export) and bundler/Vitest namespace interop.
const maybeDefault = (nanoWebNs as unknown as { default?: Partial<NanoWebApi> }).default;
const api: NanoWebApi =
  maybeDefault && maybeDefault.wallet && maybeDefault.block && maybeDefault.tools
    ? (maybeDefault as NanoWebApi)
    : (nanoWebNs as unknown as NanoWebApi);

export const wallet = api.wallet;
export const block = api.block;
export const tools = api.tools;
