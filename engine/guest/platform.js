// The seam between web APIs and Node builtins. Keeping the runtime probe here
// prevents guest integrations from depending directly on either environment.
const web = {
    async load_asset(url) {
        const response = await fetch(url);
        if (!response.ok)
            throw new Error(`failed to load guest asset: ${response.status}`);
        return new Uint8Array(await response.arrayBuffer());
    },
};
function node(getBuiltinModule) {
    const { readFile } = getBuiltinModule("node:fs/promises");
    return { load_asset: readFile };
}
const getBuiltinModule = globalThis.process?.getBuiltinModule;
/** @internal */
export const platform = getBuiltinModule ? node(getBuiltinModule) : web;
