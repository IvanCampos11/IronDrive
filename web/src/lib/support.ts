// What the app needs from the browser (e2ee.md §12.2.11). Service Workers
// and Streams are for downloads (slice 4), so they aren't required yet.

// A tiny module using a SIMD instruction (as in wasm-feature-detect).
const SIMD = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
]);

export function missingFeatures(): string[] {
  const missing: string[] = [];
  if (typeof WebAssembly !== "object") missing.push("WebAssembly");
  else if (!WebAssembly.validate(SIMD)) missing.push("WebAssembly SIMD");
  if (typeof Worker !== "function") missing.push("Web Workers");
  if (!globalThis.crypto?.subtle) missing.push("WebCrypto");
  if (typeof indexedDB !== "object") missing.push("IndexedDB");
  return missing;
}
