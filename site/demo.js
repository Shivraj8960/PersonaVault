(function (root) {
  "use strict";
  const profiles = [
    { id: "mira", name: "Mira Vale", role: "Product designer", category: "Friend",
      email: "mira@example.test", tags: ["Design", "Community"], favorite: true },
    { id: "alex", name: "Alex Rowan", role: "Research engineer", category: "Colleague",
      email: "alex@example.test", tags: ["Research", "Rust"], favorite: false },
    { id: "nina", name: "Nina Lake", role: "Community organizer", category: "Friend",
      email: "nina@example.test", tags: ["Community", "Events"], favorite: false },
  ];

  function filterProfiles(items, query, favoritesOnly) {
    const term = String(query || "").trim().toLocaleLowerCase();
    return items.filter((item) => (!favoritesOnly || item.favorite) &&
      [item.name, item.role, item.category, ...item.tags].join(" ").toLocaleLowerCase().includes(term));
  }

  if (typeof module === "object" && module.exports) {
    module.exports = { filterProfiles };
    return;
  }

  const byId = (id) => root.document.getElementById(id);
  const initial = profiles.map((item) => ({ ...item, tags: [...item.tags] }));
  let selected = profiles[0].id;
  function element(tag, text, className) {
    const node = root.document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  function render() {
    const matches = filterProfiles(profiles, byId("query").value, byId("favorites").checked);
    if (!matches.some((item) => item.id === selected)) selected = matches[0]?.id || "";
    const cards = byId("cards");
    cards.replaceChildren();
    byId("count").textContent = matches.length + (matches.length === 1 ? " profile" : " profiles");
    for (const item of matches) {
      const card = element("button", undefined, "card");
      card.type = "button";
      card.setAttribute("aria-pressed", String(item.id === selected));
      card.append(element("span", item.name.split(" ").map((part) => part[0]).join(""), "avatar"));
      const copy = element("span");
      copy.append(element("strong", item.name + (item.favorite ? " ★" : "")), element("small", item.role));
      card.append(copy);
      card.addEventListener("click", () => {
        selected = item.id;
        render();
        byId("cards").querySelector('[aria-pressed="true"]')?.focus();
      });
      cards.append(card);
    }
    const detail = byId("detail");
    detail.replaceChildren();
    const item = matches.find((entry) => entry.id === selected);
    if (!item) {
      detail.append(element("p", "No matching profiles. Try a different search."));
      return;
    }
    detail.append(element("h3", item.name), element("p", item.role + " · " + item.category, "meta"),
      element("p", item.email));
    const tags = element("p");
    for (const tag of item.tags) tags.append(element("span", tag, "tag"));
    detail.append(tags);
    const favorite = element("button", item.favorite ? "Remove favorite" : "Add favorite", "secondary");
    favorite.type = "button";
    favorite.setAttribute("aria-pressed", String(item.favorite));
    favorite.addEventListener("click", () => {
      item.favorite = !item.favorite;
      render();
      byId("detail").querySelector("button")?.focus();
    });
    detail.append(favorite);
  }
  byId("query").addEventListener("input", render);
  byId("favorites").addEventListener("change", render);
  byId("reset").addEventListener("click", () => {
    profiles.splice(0, profiles.length, ...initial.map((item) => ({ ...item, tags: [...item.tags] })));
    byId("query").value = "";
    byId("favorites").checked = false;
    selected = profiles[0].id;
    render();
  });
  render();
})(globalThis);
