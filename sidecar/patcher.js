function scan_externs(target, roots, max_depth = 4, max_properties = 10000) {
  const seen = new Set();
  const methods = new Map();
  let visited = 0;

  function walk(value, path, depth) {
    if ((typeof value !== "object" && typeof value !== "function") || value === null) return;
    if (seen.has(value) || depth > max_depth) return;
    seen.add(value);
    let keys;
    try {
      keys = Object.getOwnPropertyNames(value);
    } catch {
      return;
    }
    for (const key of keys) {
      if (++visited > max_properties) return;
      if (key === "constructor" || key === "__proto__" || key.startsWith("__")) continue;
      let descriptor;
      try {
        descriptor = Object.getOwnPropertyDescriptor(value, key);
      } catch {
        continue;
      }
      if (!descriptor || !Object.hasOwn(descriptor, "value")) continue;
      const child = descriptor.value;
      const child_path = path ? `${path}.${key}` : key;
      if (typeof child === "function") {
        methods.set(child_path, { owner: value, fn: child });
      } else if (child !== null && typeof child === "object") {
        walk(child, child_path, depth + 1);
      }
    }
  }

  for (const root of roots) {
    const descriptor = Object.getOwnPropertyDescriptor(target, root);
    if (descriptor && Object.hasOwn(descriptor, "value")) walk(descriptor.value, root, 0);
  }

  const apis = [...methods.entries()]
    .map(([path, binding]) => ({
      path,
      name: binding.fn.name || path.split(".").pop(),
      arity: binding.fn.length,
    }))
    .sort((left, right) => left.path.localeCompare(right.path));

  return {
    apis,
    call_api(path, args) {
      const binding = methods.get(path);
      if (!binding) throw new Error(`Unknown Phoenix API: ${path}`);
      return Reflect.apply(binding.fn, binding.owner, args);
    },
  };
}

function patch_phoenix(target, roots, transport, global_name = "kmdo") {
  if (Object.hasOwn(target, global_name)) throw new Error(`${global_name} already exists`);
  const scan = scan_externs(target, roots);
  const bridge = Object.freeze({
    version: 1,
    apis: Object.freeze({
      list: () => scan.apis,
      call: (path, args = []) => scan.call_api(path, args),
    }),
    ipc: Object.freeze({
      send: (name, payload = {}) => transport.send(name, payload),
      on: (name, callback) => transport.on(name, callback),
    }),
  });
  Object.defineProperty(target, global_name, {
    configurable: true,
    enumerable: false,
    writable: false,
    value: bridge,
  });
  const adapter = {
    list_apis: () => scan.apis,
    call_api: (path, args) => scan.call_api(path, args),
    send: (name, payload) => transport.send(name, payload),
    on: (name, callback) => transport.on(name, callback),
  };
  return {
    apis: scan.apis,
    bridge,
    adapter,
    uninstall() {
      if (target[global_name] === bridge) delete target[global_name];
    },
  };
}

export { patch_phoenix, scan_externs };
