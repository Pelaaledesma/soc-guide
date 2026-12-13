'use strict';
const fs = require('node:fs');

/** Lee data/sections.json y lo recarga solo si el archivo cambió (el sync semanal de MITRE lo modifica). */
function createContentStore(file) {
  let cache = null;
  let mtime = 0;

  function load() {
    const st = fs.statSync(file);
    if (!cache || st.mtimeMs !== mtime) {
      cache = JSON.parse(fs.readFileSync(file, 'utf8'));
      cache._index = new Map(cache.sections.map((s) => [s.id, s]));
      cache._text = new Map(cache.sections.map((s) => [s.id, collect(s).join('\n')]));
      mtime = st.mtimeMs;
    }
    return cache;
  }

  function collect(node, out = []) {
    if (typeof node === 'string') out.push(node);
    else if (Array.isArray(node)) node.forEach((n) => collect(n, out));
    else if (node && typeof node === 'object') Object.values(node).forEach((n) => collect(n, out));
    return out;
  }

  return {
    list() {
      const d = load();
      return {
        count: d.sections.length,
        groups: d.navGroups || [],
        sections: d.sections.map((s) => ({ id: s.id, title: s.title, icon: s.icon, desc: s.desc || '', blocks: (s.content || []).length })),
      };
    },
    get(id) {
      return load()._index.get(id) || null;
    },
    search(q, limit = 20) {
      const d = load();
      const needle = String(q).toLowerCase();
      const out = [];
      for (const s of d.sections) {
        const text = d._text.get(s.id);
        const lower = text.toLowerCase();
        let idx = lower.indexOf(needle);
        if (idx === -1 && !s.title.toLowerCase().includes(needle)) continue;
        let matches = 0;
        for (let i = idx; i !== -1; i = lower.indexOf(needle, i + needle.length)) matches++;
        const start = Math.max(0, idx - 60);
        out.push({
          id: s.id, title: s.title, icon: s.icon, matches,
          snippet: idx === -1 ? '' : text.slice(start, idx + needle.length + 80).replace(/\s+/g, ' ').trim(),
        });
      }
      return out.sort((a, b) => b.matches - a.matches).slice(0, limit);
    },
  };
}

module.exports = { createContentStore };
