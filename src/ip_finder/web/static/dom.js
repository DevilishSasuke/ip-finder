function isText(value) {
  return typeof value === "string" || typeof value === "number";
}

export function appendChildren(parent, children) {
  const items = Array.isArray(children) ? children : [children];
  for (const child of items) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (isText(child)) {
      parent.append(document.createTextNode(String(child)));
    } else {
      parent.append(child);
    }
  }
  return parent;
}

export function createElement(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  const className = options.className;
  const text = options.text;
  const attrs = options.attrs;
  const dataset = options.dataset;
  const on = options.on;

  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  if (attrs) {
    for (const [name, value] of Object.entries(attrs)) {
      if (name.toLowerCase().startsWith("on")) {
        throw new Error("Event handler attributes are not allowed.");
      }
      if (value === false || value === null || value === undefined) {
        continue;
      }
      if (value === true) {
        node.setAttribute(name, "");
      } else {
        node.setAttribute(name, String(value));
      }
    }
  }
  if (dataset) {
    for (const [name, value] of Object.entries(dataset)) {
      if (value === null || value === undefined) {
        continue;
      }
      node.dataset[name] = String(value);
    }
  }
  if (on) {
    for (const [eventName, handler] of Object.entries(on)) {
      node.addEventListener(eventName, handler);
    }
  }
  const nested = options.children === undefined ? children : options.children;
  if (nested !== undefined && nested !== null) {
    appendChildren(node, nested);
  }
  return node;
}

export function clearElement(node) {
  node.replaceChildren();
  return node;
}

export function setText(node, text) {
  node.textContent = text === undefined || text === null ? "" : String(text);
  return node;
}

export function setHidden(node, hidden) {
  node.hidden = Boolean(hidden);
  return node;
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 0);
}
