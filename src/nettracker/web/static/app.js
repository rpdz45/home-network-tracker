/* Progressive enhancement only: every page works without this file. */
"use strict";
(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const docked = matchMedia("(min-width: 1320px)");
  const EASE_OUT = "cubic-bezier(.23, 1, .32, 1)";
  const EASE_DRAWER = "cubic-bezier(.32, .72, 0, 1)";
  const SLOTS = 96;
  const ICON = (body) => `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${body}</svg>`;
  const ARROW = ICON('<path d="M12 19V5"/><path d="m6 11 6-6 6 6"/>');
  const CROSS = ICON('<path d="M18 6 6 18"/><path d="m6 6 12 12"/>');
  const COPY = ICON(
    '<g class="sheets"><rect width="13" height="13" x="8" y="8" rx="2"/><path d="M4 16a2 2 0 0 1-1-2V5a2 2 0 0 1 2-2h9a2 2 0 0 1 2 1"/></g><path class="tick" d="M5 12.5l4.5 4.5L19 7.5"/>',
  );
  const live = $("#live");
  const say = (message) => {
    live.textContent = "";
    requestAnimationFrame(() => (live.textContent = message));
  };
  const make = (tag, props = {}) => Object.assign(document.createElement(tag), props);
  const plural = (count, word) => `${count} ${word}${count > 1 ? "s" : ""}`;
  document.documentElement.classList.add("js");

  /* Copy buttons */
  const writeText = async (value) => {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(value);
    // The dashboard is often opened over plain HTTP on a LAN, without the Clipboard API.
    const area = make("textarea", { value, readOnly: true, className: "vh" });
    document.body.append(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    if (!copied) throw new Error("copy refused");
  };
  const addCopy = (root) =>
    $$("code[data-copy]", root).forEach((code) => {
      if (code.nextElementSibling?.classList.contains("copy")) return;
      const button = make("button", { type: "button", className: "copy", innerHTML: COPY });
      button.setAttribute("aria-label", `Copier ${code.textContent}`);
      if (code.closest(".devices")) button.tabIndex = -1;
      code.after(button);
    });
  document.addEventListener("click", async (event) => {
    const button = event.target.closest(".copy");
    if (!button) return;
    const value = button.previousElementSibling.textContent;
    try {
      await writeText(value);
    } catch {
      say("Copie refusée par le navigateur");
      return;
    }
    say(`${value} copié`);
    button.classList.add("done");
    clearTimeout(button.timer);
    button.timer = setTimeout(() => button.classList.remove("done"), 1400);
  });

  /* Latency chart readout */
  const wireChart = (root) => {
    const chart = $("[data-chart]", root);
    const readout = $("[data-readout]", root);
    if (!chart || !readout) return;
    const slots = $$(".history-slot", chart);
    const summary = readout.textContent;
    let current = -1;
    const show = (index, spoken) => {
      slots[current]?.classList.remove("on");
      current = Math.max(0, Math.min(slots.length - 1, index));
      slots[current].classList.add("on");
      chart.classList.add("scrub");
      readout.textContent = slots[current].dataset.read;
      if (spoken) chart.setAttribute("aria-valuetext", slots[current].dataset.read);
      chart.setAttribute("aria-valuenow", current + 1);
    };
    const reset = () => {
      slots[current]?.classList.remove("on");
      chart.classList.remove("scrub");
      readout.textContent = summary;
    };
    const set = { role: "slider", "aria-label": "Parcourir les créneaux", "aria-valuemin": 1, "aria-valuemax": slots.length, "aria-valuenow": slots.length, "aria-valuetext": summary };
    Object.entries(set).forEach(([key, value]) => chart.setAttribute(key, value));
    chart.tabIndex = 0;
    const follow = (event) => {
      const box = chart.getBoundingClientRect();
      show(Math.floor(((event.clientX - box.left) / box.width) * slots.length));
    };
    chart.addEventListener("pointermove", follow);
    chart.addEventListener("pointerdown", follow);
    chart.addEventListener("pointerleave", reset);
    chart.addEventListener("blur", reset);
    chart.addEventListener("keydown", (event) => {
      const last = slots.length - 1;
      const from = current < 0 ? last + 1 : current;
      const target = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: last }[event.key];
      if (target === undefined) return;
      event.preventDefault();
      show(target, true);
    });
  };

  /* Search, filters and sorting. Rows are moved, never re-created. */
  const plain = (text) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
  const wireList = (list) => {
    const table = $("table", list);
    const search = $("[data-search]", list);
    const buttons = $$("[data-filter]", list);
    const empty = $("[data-empty]", list);
    if (!search) return null;
    const rows = () => $$("tbody tr[data-tags]", table);
    const query = new URLSearchParams(location.search);
    const state = { filter: query.get("filtre") || "", sort: query.get("tri") || "", view: query.get("vue") === "carte" ? "carte" : "" };
    const map = wireMap(list, rows);
    const views = $$("[data-view]", list);
    search.value = query.get("q") || "";
    if (!buttons.some((button) => button.dataset.filter === state.filter)) state.filter = "";

    const glide = (change) => {
      if (reduced.matches) return change();
      const seen = (row) => {
        const box = row.getBoundingClientRect();
        return box.height && box.bottom > 0 && box.top < innerHeight ? box.top : null;
      };
      const before = new Map(rows().map((row) => [row, seen(row)]));
      change();
      for (const row of rows()) {
        const top = seen(row);
        if (top === null) continue;
        const from = before.get(row);
        if (from === null) row.animate({ opacity: [0, 1] }, { duration: 160, easing: "ease" });
        else if (Math.abs(from - top) > 1)
          row.animate({ transform: [`translateY(${from - top}px)`, "none"] }, { duration: 240, easing: EASE_OUT });
      }
    };

    const headers = $$("[data-sort]", table);
    const value = (row, key) => {
      if (key === "name") return plain($(".device-name", row).textContent);
      if (key === "addr") return row.dataset.addr.split(".").reduce((sum, part) => sum * 256 + Number(part), 0) || Infinity;
      return Number(row.dataset[key]);
    };
    const sort = () => {
      if (!state.sort) return;
      const key = state.sort.replace("-", "");
      const header = headers.find((item) => item.dataset.sort === key);
      if (!header) return;
      const way = state.sort.startsWith("-") ? -1 : 1;
      headers.forEach((item) => item.removeAttribute("aria-sort"));
      header.setAttribute("aria-sort", way > 0 ? "ascending" : "descending");
      const keyed = rows().map((row) => [value(row, key), row]);
      keyed.sort(([a], [b]) => way * (typeof a === "string" ? a.localeCompare(b, "fr", { numeric: true }) : a === b ? 0 : a - b));
      table.tBodies[0].append(...keyed.map(([, row]) => row));
    };

    const apply = () => {
      const words = plain(search.value).split(/\s+/).filter(Boolean);
      const counts = {};
      let shown = 0;
      for (const row of rows()) {
        const text = plain(row.textContent);
        const found = words.every((word) => text.includes(word));
        const tags = row.dataset.tags.split(" ");
        if (found) ["", ...tags].forEach((tag) => (counts[tag] = (counts[tag] || 0) + 1));
        row.hidden = !found || (state.filter && !tags.includes(state.filter));
        shown += !row.hidden;
      }
      $$("tbody", table).forEach((body) => {
        const day = $(".day", body);
        if (day) day.hidden = !$("tr[data-tags]:not([hidden])", body);
      });
      buttons.forEach((button) => {
        button.setAttribute("aria-pressed", button.dataset.filter === state.filter);
        $("span", button).textContent = counts[button.dataset.filter] || 0;
      });
      const mapped = state.view === "carte" && rows().length > 0;
      table.hidden = mapped;
      $("[data-lane-legend]", list)?.toggleAttribute("hidden", mapped);
      $("[data-map-legend]", list)?.toggleAttribute("hidden", !mapped || !shown);
      views.forEach((button) => button.setAttribute("aria-pressed", button.dataset.view === state.view));
      map?.draw(mapped && shown > 0);
      empty.hidden = shown > 0 || !rows().length;
      empty.textContent = search.value
        ? `Aucun ${list.dataset.noun} ne correspond à « ${search.value} ».`
        : `Aucun ${list.dataset.noun} dans cette catégorie.`;
      const next = new URLSearchParams();
      if (search.value) next.set("q", search.value);
      if (state.filter) next.set("filtre", state.filter);
      if (state.sort) next.set("tri", state.sort);
      if (state.view) next.set("vue", state.view);
      const suffix = next.size ? `?${next}` : "";
      history.replaceState(history.state, "", location.pathname + suffix + location.hash);
      return shown;
    };

    let pause;
    search.addEventListener("input", () => {
      const shown = apply();
      clearTimeout(pause);
      pause = setTimeout(() => say(plural(shown, list.dataset.noun)), 500);
    });
    buttons.forEach((button) =>
      button.addEventListener("click", () => {
        state.filter = button.dataset.filter;
        glide(apply);
        say(plural(rows().filter((row) => !row.hidden).length, list.dataset.noun));
      }),
    );
    views.forEach((button) =>
      button.addEventListener("click", () => {
        if (state.view === button.dataset.view) return;
        state.view = button.dataset.view;
        apply();
        map?.enter(state.view === "carte");
      }),
    );
    headers.forEach((header) => {
      const button = make("button", { type: "button", className: "sort", innerHTML: `<span>${header.innerHTML}</span>${ARROW}` });
      header.replaceChildren(button);
      button.addEventListener("click", () => {
        const now = header.getAttribute("aria-sort");
        const key = header.dataset.sort;
        // Most recent first is the natural first click for dates.
        const down = now ? now === "ascending" : key === "seen";
        state.sort = (down ? "-" : "") + key;
        glide(() => {
          sort();
          apply();
        });
      });
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
      if (event.target.closest("input, select, textarea")) return;
      event.preventDefault();
      search.focus();
      search.select();
    });
    search.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || !search.value) return;
      event.preventDefault();
      event.stopPropagation();
      search.value = "";
      apply();
    });
    sort();
    apply();
    // What the reader can currently pick from: table rows, or cards on the map.
    const items = () => (state.view === "carte" && map ? map.cards() : rows().filter((row) => !row.hidden));
    return { rows, items, light: () => map?.light(), refresh: () => (sort(), apply()) };
  };

  /* Map: the same rows, grouped by type around the gateway. Lines are not cabling. */
  const GROUPS = { computer: "Ordinateurs", phone: "Téléphones", network: "Équipements réseau", iot: "Objets connectés", tv: "Télévisions", nas: "Stockage", camera: "Caméras", other: "Autres", none: "Type non renseigné" };
  const wireMap = (list, rows) => {
    const map = $("[data-map]", list);
    if (!map) return null;
    const canvas = $(".wires", map);
    const nodes = new Map();
    const wires = new Map();
    const folded = new Set();
    const ROW = 44;
    const HALF = 18;
    let places = new Map();
    let tree = [];
    let compact = false;
    let width = 0;
    let frame = 0;

    const node = (key, tag, className) => {
      let item = nodes.get(key);
      if (item && item.tagName !== tag.toUpperCase()) {
        item.remove();
        item = null;
      }
      if (!item) {
        item = make(tag);
        nodes.set(key, item);
        map.append(item);
      }
      item.className = className;
      return item;
    };
    const wire = (key, className) => {
      let item = wires.get(key);
      if (!item) {
        item = document.createElementNS(canvas.namespaceURI, "path");
        wires.set(key, item);
        canvas.append(item);
      }
      const lit = item.classList.contains("lit");
      item.setAttribute("class", className);
      item.classList.toggle("lit", lit);
    };
    const card = (row, root) => {
      const item = node(root ? "root" : row.dataset.id, "a", root ? "node root" : "node card");
      item.href = $(".device-name", row).getAttribute("href");
      item.dataset.id = row.dataset.id;
      if (row.hasAttribute("aria-current")) item.setAttribute("aria-current", "true");
      else item.removeAttribute("aria-current");
      const name = make("span", { className: "node-name", textContent: $(".device-name", row).textContent });
      const parts = [$(".who .ic", row).cloneNode(true), name];
      if (row.dataset.role === "this-computer") parts.push(make("span", { className: "node-note", textContent: "ce PC" }));
      if (!root) {
        const valid = $(".valid.todo", row);
        if (valid) parts.push(valid.cloneNode(true));
        parts.push(make("span", { className: "node-addr", textContent: row.dataset.addr }));
      }
      parts.push(make("span", { className: "vh", textContent: `, ${$(".ping", row).textContent.trim()}` }));
      item.replaceChildren(...parts);
      return item;
    };
    const curve = (x, y, toX, toY) => `M${x} ${y}C${(x + toX) / 2} ${y} ${(x + toX) / 2} ${toY} ${toX} ${toY}`;
    const place = () => {
      for (const [key, [x, y]] of places) nodes.get(key).style.transform = `translate(${x}px, ${y}px)`;
      const [rootX, rootY] = places.get("root");
      const root = nodes.get("root");
      for (const group of tree) {
        const [x, y] = places.get(group.key);
        // On a narrow map the shared stem is neutral: only the last stretch carries a device state.
        const last = group.open.length ? places.get(group.open.at(-1).dataset.id)[1] + HALF : 0;
        const stem = last ? `M${x + 14} ${y + HALF * 2}V${last}` : "";
        wires.get(group.key).setAttribute(
          "d",
          compact ? `M${rootX + 12} ${rootY + root.high}V${y + HALF}H${x}${stem}` : curve(rootX + root.wide, rootY + root.high / 2, x, y + HALF),
        );
        for (const row of group.open) {
          const [cardX, cardY] = places.get(row.dataset.id);
          wires.get(row.dataset.id).setAttribute(
            "d",
            compact ? `M${x + 14} ${cardY + HALF}H${cardX}` : curve(x + nodes.get(group.key).wide, y + HALF, cardX, cardY + HALF),
          );
        }
      }
    };
    const light = (key) => {
      const current = nodes.get(key)?.dataset.id ?? key ?? $("[aria-current]", map)?.dataset.id;
      const group = tree.find((item) => item.key === current || item.rows.some((row) => row.dataset.id === current));
      for (const [name, item] of wires)
        item.classList.toggle("lit", !!group && (name === group.key || name === current || (current === group.key && group.rows.some((row) => row.dataset.id === name))));
    };

    const draw = (visible, animate = true) => {
      const fresh = map.hidden;
      cancelAnimationFrame(frame);
      map.hidden = !visible;
      if (!visible) return;
      width = map.clientWidth;
      compact = width < 640;
      map.classList.toggle("compact", compact);
      const gateways = rows().filter((row) => row.dataset.role === "gateway");
      // Several gateways mean several networks were scanned: none of them owns every device.
      const box = gateways.length === 1 ? gateways[0] : null;
      const groups = new Map();
      for (const row of rows()) {
        if (row.hidden || row === box) continue;
        const type = row.dataset.type in GROUPS ? row.dataset.type : "none";
        groups.set(type, [...(groups.get(type) || []), row]);
      }
      const label = (row) => $(".device-name", row).textContent;
      tree = Object.keys(GROUPS)
        .filter((type) => groups.has(type))
        .map((type) => {
          const members = groups.get(type).sort((a, b) => label(a).localeCompare(label(b), "fr", { numeric: true }));
          return { type, key: `type-${type}`, rows: members, open: folded.has(type) ? [] : members };
        });

      const before = places;
      const order = [];
      if (box) card(box, true);
      else node("root", "span", "node root").textContent = "Réseau local";
      order.push("root");
      for (const group of tree) {
        const button = node(group.key, "button", "node kind");
        button.type = "button";
        button.dataset.fold = group.type;
        button.setAttribute("aria-expanded", !folded.has(group.type));
        button.replaceChildren(GROUPS[group.type], make("span", { textContent: group.rows.length }));
        wire(group.key, "");
        order.push(group.key);
        for (const row of group.open) {
          card(row, false);
          wire(row.dataset.id, row.dataset.tags.split(" ")[0]);
          order.push(row.dataset.id);
        }
      }
      const kept = new Set(order);
      for (const store of [nodes, wires])
        for (const [key, item] of store)
          if (!kept.has(key)) {
            item.remove();
            store.delete(key);
          }
      // Keyboard order follows the drawing, and an item in place is never moved, to keep focus.
      let previous = canvas;
      for (const key of order) {
        const item = nodes.get(key);
        if (previous.nextElementSibling !== item) previous.after(item);
        previous = item;
      }

      const wide = compact ? width - 64 : Math.min(460, Math.round(width * 0.44));
      const cardX = width - wide;
      const kindX = compact ? 24 : Math.round((width - wide) * 0.42);
      map.style.setProperty("--card", `${wide}px`);
      for (const key of ["root", ...tree.map((group) => group.key)]) {
        const item = nodes.get(key);
        item.wide = item.offsetWidth;
        item.high = item.offsetHeight;
      }
      const next = new Map();
      let y = compact ? 60 : 8;
      for (const group of tree) {
        if (compact) {
          next.set(group.key, [kindX, y]);
          y += 40;
        } else next.set(group.key, [kindX, y + (Math.max(0, group.open.length - 1) * ROW) / 2]);
        group.open.forEach((row, index) => next.set(row.dataset.id, [cardX, y + index * ROW]));
        y += (compact ? group.open.length : Math.max(1, group.open.length)) * ROW + 12;
      }
      const high = nodes.get("root").high;
      const height = Math.max(y, high + 16);
      // On a long map the root stays within the first screen.
      next.set("root", compact ? [0, 0] : [0, Math.round(Math.max(8, Math.min(height / 2 - high / 2, innerHeight * 0.35)))]);
      map.style.height = `${height}px`;

      const settle = () => {
        places = next;
        place();
      };
      light();
      if (fresh || !animate || reduced.matches || order.length > 150 || !before.size) return settle();
      for (const key of order)
        if (!before.has(key))
          for (const item of [nodes.get(key), wires.get(key)]) item?.animate({ opacity: [0, 1] }, { duration: 200, easing: "ease" });
      const start = performance.now();
      const step = (now) => {
        const part = Math.min(1, Math.max(0, (now - start) / 280));
        const eased = 1 - (1 - part) ** 4;
        places = new Map(
          [...next].map(([key, [x, top]]) => {
            const [fromX, fromY] = before.get(key) || [x, top];
            return [key, [fromX + (x - fromX) * eased, fromY + (top - fromY) * eased]];
          }),
        );
        place();
        if (part < 1) frame = requestAnimationFrame(step);
      };
      step(start);
    };
    /* Lines grow from the gateway once, when the reader opens the map */
    const enter = (shown) => {
      if (!shown || map.hidden || reduced.matches || nodes.size > 150) return;
      const grow = (key, delay) => {
        wires.get(key).animate({ clipPath: ["inset(-9px 100% -9px 0)", "inset(-9px 0 -9px 0)"] }, { duration: 320, delay, easing: EASE_OUT, fill: "backwards" });
        nodes.get(key).animate({ opacity: [0, 1] }, { duration: 180, delay: delay + 80, easing: "ease", fill: "backwards" });
      };
      tree.forEach((group, index) => {
        const delay = Math.min(index * 25, 150);
        grow(group.key, delay);
        group.open.forEach((row) => grow(row.dataset.id, delay + 120));
      });
    };

    const keyOf = (event) => {
      const item = event.target.closest?.(".node");
      return item && (item.dataset.id || (item.dataset.fold && `type-${item.dataset.fold}`));
    };
    map.addEventListener("pointerover", (event) => event.pointerType !== "touch" && light(keyOf(event)));
    map.addEventListener("pointerleave", () => light());
    map.addEventListener("focusin", (event) => event.target.matches(":focus-visible") && light(keyOf(event)));
    map.addEventListener("focusout", () => light());
    map.addEventListener("click", (event) => {
      const button = event.target.closest("[data-fold]");
      if (!button) return;
      const { fold } = button.dataset;
      if (!folded.delete(fold)) folded.add(fold);
      draw(true);
    });
    new ResizeObserver(() => {
      if (!map.hidden && map.clientWidth !== width) draw(true, false);
    }).observe(map);
    document.fonts?.ready.then(() => map.hidden || draw(true, false));
    return { draw, enter, light, cards: () => $$("a.node", map) };
  };

  /* One time cursor across every device, like a state timeline */
  const wireCursor = (list, rows) => {
    const axis = $("[data-axis]", list);
    if (!axis) return;
    const title = $(".lane-t", list);
    const label = title.textContent;
    const step = Number(axis.dataset.minutes) * 60000;
    const clock = new Intl.DateTimeFormat("fr-FR", { timeZone: "Europe/Paris", hour: "2-digit", minute: "2-digit" });
    const line = make("i", { className: "cross" });
    list.append(line);
    let current = SLOTS - 1;
    const read = (index) => {
      current = Math.max(0, Math.min(SLOTS - 1, index));
      const count = { ok: 0, no: 0, na: 0 };
      for (const row of rows()) {
        if (row.hidden) continue;
        const code = $(".lane", row)?.dataset.codes[current] ?? "-";
        count[code === "-" ? "na" : code === "0" ? "no" : "ok"] += 1;
      }
      const text = `${clock.format(Date.parse(axis.dataset.start) + current * step)} : ${count.ok} avec réponse, ${count.no} sans, ${count.na} non mesurés`;
      title.textContent = text;
      const box = axis.getBoundingClientRect();
      const frame = list.getBoundingClientRect();
      const table = $("table", list).getBoundingClientRect();
      const x = box.left - frame.left + ((current + 0.5) / SLOTS) * box.width;
      line.style.transform = `translate(${Math.round(x)}px, ${Math.round(box.bottom - frame.top + 8)}px)`;
      line.style.height = `${Math.max(0, Math.round(table.bottom - box.bottom - 8))}px`;
      list.classList.add("reading");
      axis.setAttribute("aria-valuenow", current + 1);
      axis.setAttribute("aria-valuetext", text);
    };
    const reset = () => {
      list.classList.remove("reading");
      title.textContent = label;
    };
    const set = { role: "slider", tabindex: 0, "aria-label": "Comparer les appareils à une heure donnée", "aria-valuemin": 1, "aria-valuemax": SLOTS, "aria-valuenow": SLOTS, "aria-valuetext": label };
    Object.entries(set).forEach(([key, value]) => axis.setAttribute(key, value));
    let frame = 0;
    list.addEventListener("pointermove", (event) => {
      if (event.pointerType === "touch") return;
      const inside = event.target.closest(".c-lane");
      const { clientX } = event;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        if (!inside) return document.activeElement === axis ? undefined : reset();
        const box = axis.getBoundingClientRect();
        read(Math.floor(((clientX - box.left) / box.width) * SLOTS));
      });
    });
    list.addEventListener("pointerleave", () => {
      cancelAnimationFrame(frame);
      reset();
    });
    axis.addEventListener("focus", () => axis.matches(":focus-visible") && read(current));
    axis.addEventListener("blur", reset);
    axis.addEventListener("keydown", (event) => {
      const target = { ArrowLeft: current - 1, ArrowRight: current + 1, PageUp: current - 4, PageDown: current + 4, Home: 0, End: SLOTS - 1 }[event.key];
      if (target === undefined) return;
      event.preventDefault();
      read(target);
    });
  };

  /* Server pages stay the only source of markup and data */
  const load = async (url, options) => {
    const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "text/html" }, ...options });
    if (new URL(response.url).pathname === "/login") {
      location.assign("/login");
      return new Promise(() => {});
    }
    if (!response.ok) throw new Error(String(response.status));
    return new DOMParser().parseFromString(await response.text(), "text/html");
  };

  const wireEdit = (root, saved) => {
    const form = $("[data-edit]", root);
    if (!form) return;
    form.addEventListener("input", () => (form.dataset.dirty = "yes"));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = event.submitter || $("button", form);
      // Encoded as the server expects, with the pressed button included.
      const body = new URLSearchParams(new FormData(form));
      if (button.name) body.set(button.name, button.value);
      const text = button.textContent;
      $("[role=alert]", form)?.remove();
      $$("button", form).forEach((item) => (item.disabled = true));
      button.setAttribute("aria-busy", "true");
      button.textContent = "Enregistrement…";
      try {
        const page = await load(form.action, { method: "POST", body });
        delete form.dataset.dirty;
        await saved(page);
        say("Modifications enregistrées");
      } catch {
        $$("button", form).forEach((item) => (item.disabled = false));
        button.removeAttribute("aria-busy");
        button.textContent = text;
        const fault = make("p", { className: "fault", textContent: "Enregistrement impossible. Rechargez la page, puis réessayez." });
        fault.setAttribute("role", "alert");
        form.append(fault);
      }
    });
  };
  const confirmSaved = (root) => {
    const acts = $("[data-edit] .acts", root);
    if (!acts) return;
    const note = make("span", { className: "saved", textContent: "Enregistré" });
    acts.append(note);
    note.animate({ opacity: [0, 1] }, { duration: 160 });
    setTimeout(() => {
      const fade = note.animate({ opacity: [1, 0] }, { duration: 200, fill: "forwards" });
      fade.finished.then(() => note.remove());
    }, 2200);
  };
  const mayLeave = (root) =>
    !$("[data-dirty]", root) || confirm("Les modifications de cette fiche ne sont pas enregistrées. Les abandonner ?");

  /* Device panel, docked beside the list on wide screens */
  const wirePanel = (list, control) => {
    const work = $("#work");
    const panel = $("#panel");
    if (!work || !panel) return;
    const rows = control.rows;
    const rowOf = (id) => rows().find((row) => row.dataset.id === id);
    const itemOf = (id) => control.items().find((item) => item.dataset.id === id);
    const linkOf = (item) => (item.matches("a") ? item : $(".device-name", item));
    let open = "";
    let request = 0;

    const mark = (id) => {
      for (const item of new Set([...rows(), ...control.items()]))
        if (item.dataset.id === id) item.setAttribute("aria-current", "true");
        else item.removeAttribute("aria-current");
      control.light();
    };
    const fill = (page, id) => {
      const bar = make("div", { className: "panel-bar" });
      const full = make("a", { href: `/devices/${id}`, textContent: "Ouvrir la fiche complète" });
      const close = make("button", { type: "button", innerHTML: CROSS });
      close.setAttribute("aria-label", "Fermer la fiche");
      close.addEventListener("click", leave);
      bar.append(full, close);
      const parts = $$("[data-panel]", page);
      if (!parts.length) throw new Error("unexpected page");
      panel.replaceChildren(bar, ...parts.map((part) => document.adoptNode(part)));
      $$("[data-page]", panel).forEach((part) => part.remove());
      // The list already owns the h1.
      for (const [from, to] of [["h2", "h3"], ["h1", "h2"]])
        $$(from, panel).forEach((old) => {
          const heading = make(to, { id: old.id, innerHTML: old.innerHTML });
          old.replaceWith(heading);
        });
      $("h2", panel).tabIndex = -1;
      addCopy(panel);
      wireChart(panel);
      wireEdit(panel, async (next) => {
        fill(next, id);
        confirmSaved(panel);
        $("h2", panel).focus({ preventScroll: true });
        await update(id);
      });
      $$("[data-window]", panel).forEach((link) =>
        link.addEventListener("click", async (event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey) return;
          event.preventDefault();
          if (!mayLeave(panel)) return;
          const top = panel.scrollTop;
          const pick = link.textContent;
          try {
            fill(await load(link.href), id);
          } catch {
            return location.assign(link.href);
          }
          panel.scrollTop = top;
          $$("[data-window]", panel).find((item) => item.textContent === pick)?.focus({ preventScroll: true });
        }),
      );
    };
    const show = async (id, { slide = false, focus = false } = {}) => {
      const ticket = ++request;
      const previous = open;
      open = id;
      mark(id);
      let page;
      try {
        page = await load(`/devices/${id}`);
        if (ticket !== request) return;
        fill(page, id);
      } catch {
        if (ticket === request) location.assign(`/devices/${id}`);
        return;
      }
      const first = panel.hidden;
      panel.hidden = false;
      work.classList.add("open");
      panel.scrollTop = 0;
      if (first && slide)
        panel.animate(
          reduced.matches ? { opacity: [0, 1] } : { transform: ["translateX(32px)", "none"], opacity: [0, 1] },
          { duration: 220, easing: EASE_DRAWER },
        );
      else if (previous !== id && slide) $(".head", panel)?.animate({ opacity: [0.3, 1] }, { duration: 140 });
      itemOf(id)?.scrollIntoView({ block: "nearest" });
      if (focus) $("h2", panel).focus({ preventScroll: true });
      else say(`Fiche de ${$("h2", panel).textContent} affichée`);
    };
    const hide = () => {
      const row = itemOf(open);
      const inside = panel.contains(document.activeElement) || document.activeElement === document.body;
      open = "";
      request += 1;
      mark("");
      panel.hidden = true;
      panel.replaceChildren();
      work.classList.remove("open");
      if (row && inside) linkOf(row).focus({ preventScroll: true });
    };
    const leave = () => {
      if (!mayLeave(panel)) return;
      if (history.state?.panel) history.back();
      else {
        history.replaceState(null, "", location.pathname + location.search);
        hide();
      }
    };
    const go = (id, options) => {
      if (id === open || !mayLeave(panel)) return;
      const url = `${location.pathname}${location.search}#appareil-${id}`;
      if (open) history.replaceState(history.state, "", url);
      else history.pushState({ panel: true }, "", url);
      show(id, options);
    };
    const sync = () => {
      const id = /^#appareil-(\d+)$/.exec(location.hash)?.[1];
      if (id && docked.matches && rowOf(id)) {
        if (id !== open) show(id);
      } else if (open) hide();
    };
    addEventListener("popstate", sync);

    list.addEventListener("click", (event) => {
      if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const row = event.target.closest("tr[data-id], a.node");
      if (!row || event.target.closest("button")) return;
      const link = event.target.closest("a");
      if (!link && String(getSelection())) return;
      if (!docked.matches) {
        if (!link) location.assign(linkOf(row).href);
        return;
      }
      event.preventDefault();
      if (row.dataset.id === open) return leave();
      linkOf(row).focus({ preventScroll: true });
      go(row.dataset.id, { slide: event.detail > 0, focus: event.detail === 0 });
    });
    let wait;
    list.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const row = event.target.closest(".device-name")?.closest("tr") || event.target.closest("a.node");
      if (!row) return;
      const shown = control.items();
      const next = shown[shown.indexOf(row) + (event.key === "ArrowDown" ? 1 : -1)];
      event.preventDefault();
      if (!next) return;
      linkOf(next).focus();
      if (!open) return;
      clearTimeout(wait);
      wait = setTimeout(() => go(next.dataset.id), 120);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && open && !event.defaultPrevented) leave();
    });

    const update = async (changed, page) => {
      page ??= await load("/");
      const fresh = new Map($$("tr[data-id]", page).map((row) => [row.dataset.id, row]));
      const known = new Set();
      for (const row of rows()) {
        const next = fresh.get(row.dataset.id);
        known.add(row.dataset.id);
        if (!next) {
          row.remove();
          continue;
        }
        const focused = row.contains(document.activeElement);
        Object.assign(row.dataset, next.dataset);
        row.replaceChildren(...next.children);
        addCopy(row);
        if (focused) linkOf(row).focus({ preventScroll: true });
      }
      for (const [id, row] of fresh)
        if (!known.has(id)) {
          $("tbody", list).append(document.adoptNode(row));
          addCopy(row);
        }
      const head = $("main > .head .facts", page);
      if (head) $("main > .head .facts")?.replaceWith(document.adoptNode(head));
      const axis = $("[data-axis]", list);
      const nextAxis = $("[data-axis]", page);
      if (axis && nextAxis) {
        axis.dataset.start = nextAxis.dataset.start;
        axis.replaceChildren(...nextAxis.children);
      }
      control.refresh();
      mark(open);
      const target = changed && itemOf(changed);
      if (target)
        (target.matches("a") ? [target] : $$("td", target)).forEach((cell) =>
          cell.animate({ backgroundColor: ["#cfe3d9", "#cfe3d900"] }, { duration: 900, easing: "ease" }),
        );
    };
    // Measurements arrive in the background: show them without a reload, and only when they changed.
    const stamp = (root) => $("[data-follow]", root)?.outerHTML;
    const poll = async () => {
      if (document.hidden || stamp(document) === undefined) return;
      try {
        const page = await load("/");
        if (stamp(page) !== stamp(document)) await update("", page);
      } catch {
        // The next attempt will tell; the page keeps the last known values.
      }
    };
    setInterval(poll, 30000);
    document.addEventListener("visibilitychange", poll);
    sync();
  };

  /* Forms that contact a router can take several seconds */
  const wireForms = () => {
    $$("form[method=post]:not([data-edit])").forEach((form) =>
      form.addEventListener("submit", (event) => {
        const button = event.submitter;
        if (!button) return;
        button.dataset.text = button.textContent;
        setTimeout(() => {
          button.disabled = true;
          button.setAttribute("aria-busy", "true");
          button.textContent = "En cours…";
        });
      }),
    );
    addEventListener("pageshow", (event) => {
      if (!event.persisted) return;
      $$("button[aria-busy]").forEach((button) => {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        button.textContent = button.dataset.text;
      });
    });
    const kind = $("[data-kind]");
    if (!kind) return;
    const adapt = () => $$("[data-only]").forEach((part) => (part.hidden = part.dataset.only !== kind.value));
    kind.addEventListener("change", adapt);
    adapt();
  };

  /* Follow a running scan; the server page stays the only source of state */
  const wireScan = () => {
    const box = $("[data-scan]");
    if (!box?.hasAttribute("data-running")) return;
    let misses = 0;
    const follow = async () => {
      let next;
      try {
        next = $("[data-scan]", await load("/scan"));
        misses = 0;
      } catch {
        misses += 1;
        if (misses < 5) setTimeout(follow, 2000);
        else say("Suivi du scan interrompu. Rechargez la page.");
        return;
      }
      if (next.hasAttribute("data-running")) {
        const states = $$(".steps li", next);
        $$(".steps li", box).forEach((item, index) => {
          const now = states[index].hasAttribute("aria-current");
          if (now && !item.hasAttribute("aria-current")) say(item.textContent.trim());
          item.dataset.state = states[index].dataset.state;
          item.toggleAttribute("aria-current", now);
          if (now) item.setAttribute("aria-current", "step");
        });
        setTimeout(follow, 1000);
        return;
      }
      box.removeAttribute("data-running");
      box.replaceChildren(...next.childNodes);
      addCopy(box);
      wireForms();
      const result = $(".notice", box);
      if (!result) return;
      say(result.textContent.trim());
      result.animate({ opacity: [0, 1] }, { duration: 200, easing: "ease" });
    };
    setTimeout(follow, 1000);
  };

  const wireDevicePage = () => {
    const main = $("main");
    wireChart(main);
    wireEdit(main, (page) => {
      main.replaceChildren(...$("main", page).childNodes);
      document.title = page.title;
      addCopy(main);
      wireDevicePage();
      confirmSaved(main);
    });
  };

  addCopy(document);
  const list = $("[data-list]");
  if (list) {
    const control = wireList(list);
    if (control) {
      wireCursor(list, control.rows);
      wirePanel(list, control);
    }
  } else wireDevicePage();
  wireForms();
  wireScan();
})();
