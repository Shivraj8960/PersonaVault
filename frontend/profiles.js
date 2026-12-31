(function exposePersonaProfiles(root) {
  "use strict";

  const MAX_SOURCE_PHOTO_BYTES = 8 * 1024 * 1024;
  const MAX_PHOTO_BYTES = 96 * 1024;
  const MAX_IMAGE_DIMENSION = 4096;
  const MAX_IMAGE_PIXELS = 8_000_000;
  const PAGE_SIZE = 20;
  const byId = (id) => root.document.getElementById(id);

  function textElement(tagName, className, text) {
    const element = root.document.createElement(tagName);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = String(text);
    return element;
  }

  function displayName(profile) {
    return profile.preferred_name
      ? `${profile.full_name} (${profile.preferred_name})`
      : profile.full_name;
  }

  function initials(name) {
    const parts = String(name || "").trim().split(/\s+/).filter(Boolean).slice(0, 2);
    return parts.map((part) => Array.from(part)[0] || "").join("").toLocaleUpperCase();
  }

  function safePhotoUrl(value) {
    return typeof value === "string" &&
      /^\/api\/profiles\/[0-9a-f-]{36}\/photo$/.test(value)
      ? value
      : null;
  }

  function safeImageData(photo) {
    if (
      !photo ||
      photo.mime_type !== "image/jpeg" ||
      typeof photo.data_base64 !== "string" ||
      photo.data_base64.length > Math.ceil(MAX_PHOTO_BYTES * 4 / 3) + 8 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(photo.data_base64)
    ) {
      return null;
    }
    return `data:image/jpeg;base64,${photo.data_base64}`;
  }

  function safeExternalUrl(value) {
    if (typeof value !== "string") return null;
    try {
      const url = new URL(value);
      if (
        !["http:", "https:"].includes(url.protocol) ||
        !url.hostname ||
        url.username ||
        url.password
      ) {
        return null;
      }
      return url.href;
    } catch (_error) {
      return null;
    }
  }


  // vCard 4.0 export contains only fields the user explicitly chooses to download.
  function escapeVCardText(value) {
    return String(value).replace(/\r\n?/g, "\n")
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
      .replace(/\\/g, "\\\\").replace(/\n/g, "\\n")
      .replace(/;/g, "\\;").replace(/,/g, "\\,");
  }

  function foldVCardLine(line) {
    const encoder = new TextEncoder();
    let result = "";
    let bytes = 0;
    for (const character of line) {
      const size = encoder.encode(character).length;
      if (bytes + size > 75) {
        result += "\r\n ";
        bytes = 1;
      }
      result += character;
      bytes += size;
    }
    return result;
  }

  function formatVCard(profile) {
    const basic = profile?.basic || {};
    const contact = profile?.contact || {};
    const professional = profile?.professional || {};
    const name = typeof basic.full_name === "string" ? basic.full_name.trim() : "";
    if (!name) throw new Error("A contact name is required.");
    const lines = ["BEGIN:VCARD", "VERSION:4.0", "FN:" + escapeVCardText(name)];
    const add = (property, value) => {
      if (typeof value === "string" && value.trim()) {
        lines.push(property + ":" + escapeVCardText(value.trim()));
      }
    };
    for (const email of Array.isArray(contact.email_addresses) ? contact.email_addresses : []) {
      add("EMAIL", email);
    }
    for (const phone of Array.isArray(contact.phone_numbers) ? contact.phone_numbers : []) {
      add("TEL;VALUE=text", phone);
    }
    add("ORG", professional.organization);
    add("TITLE", professional.job_title);
    const website = safeExternalUrl(contact.personal_website);
    if (website) lines.push("URL:" + website);
    lines.push("END:VCARD");
    return lines.map(foldVCardLine).join("\r\n") + "\r\n";
  }

  function listLines(value) {
    return String(value || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function labelledLines(value) {
    const output = [];
    for (const line of listLines(value)) {
      const separator = line.indexOf("|");
      if (separator <= 0) return null;
      const label = line.slice(0, separator).trim();
      const url = line.slice(separator + 1).trim();
      if (!label || !url) return null;
      output.push({ label, url });
    }
    return output;
  }

  function create(api, callbacks) {
    const state = {
      active: false,
      epoch: 0,
      listRequest: 0,
      dashboardRequest: 0,
      searchController: null,
      dashboardController: null,
      profiles: [],
      current: null,
      page: 1,
      hasMore: false,
      scanCursor: null,
      scanComplete: false,
      scanBlocked: false,
      lastScanned: 0,
      scanStarted: false,
      searchCriteria: null,
      view: "grid",
      mode: "list",
      dirty: false,
      busy: false,
      photoProcessing: false,
      photoBase64: null,
      previewUrl: null,
      deleteBusy: false,
    };

    const listView = byId("profile-list-view");
    const detailView = byId("profile-detail-view");
    const detailContent = byId("profile-detail-content");
    const formView = byId("profile-form-view");
    const form = byId("profile-form");
    const message = byId("profiles-message");
    const formError = byId("profile-form-error");
    const photoPreview = byId("profile-photo-preview");
    const photoFallback = byId("profile-photo-empty");
    const photoInput = byId("profile-photo-input");
    const deleteDialog = byId("profile-delete-dialog");
    const nameCollator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

    function clearPreviewUrl() {
      if (state.previewUrl) {
        root.URL.revokeObjectURL(state.previewUrl);
        state.previewUrl = null;
      }
    }

    function setDirty(dirty) {
      state.dirty = Boolean(dirty);
      if (state.dirty) root.addEventListener("beforeunload", warnBeforeLeave);
      else root.removeEventListener("beforeunload", warnBeforeLeave);
    }

    function warnBeforeLeave(event) {
      if (!state.dirty) return;
      event.preventDefault();
      event.returnValue = "";
    }

    function clearSensitiveState() {
      state.epoch += 1;
      state.listRequest += 1;
      state.dashboardRequest += 1;
      if (state.searchController) state.searchController.abort();
      if (state.dashboardController) state.dashboardController.abort();
      state.searchController = null;
      state.dashboardController = null;
      state.active = false;
      state.profiles = [];
      state.current = null;
      state.page = 1;
      state.hasMore = false;
      state.scanCursor = null;
      state.scanComplete = false;
      state.scanBlocked = false;
      state.lastScanned = 0;
      state.scanStarted = false;
      state.searchCriteria = null;
      state.view = "grid";
      state.mode = "list";
      state.busy = false;
      state.photoProcessing = false;
      state.photoBase64 = null;
      state.deleteBusy = false;
      setDirty(false);
      clearPreviewUrl();
      form.reset();
      byId("profile-search-form").reset();
      photoInput.disabled = false;
      byId("save-profile-button").disabled = false;
      detailContent.replaceChildren();
      byId("profiles-grid").replaceChildren();
      byId("profile-category-chips").replaceChildren();
      byId("profile-tag-chips").replaceChildren();
      byId("profile-recent-updated").replaceChildren();
      byId("profile-recent-created").replaceChildren();
      byId("profile-filter-category").replaceChildren(
        textElement("option", "", "Any category"),
      );
      byId("profile-filter-category").firstElementChild.value = "";
      for (const id of [
        "profile-stat-total",
        "profile-stat-favorites",
        "profile-stat-categories",
        "profile-stat-tags",
        "profile-stat-photos",
      ]) byId(id).textContent = "—";
      byId("profile-overview-status").textContent = "";
      byId("profile-search-status").textContent = "";
      byId("profile-scan-note").textContent = "";
      byId("profile-scan-note").hidden = true;
      byId("profile-search-more").hidden = true;
      byId("profile-search-cancel").hidden = true;
      byId("profile-grid-view").setAttribute("aria-pressed", "true");
      byId("profile-list-view-button").setAttribute("aria-pressed", "false");
      message.textContent = "";
      formError.textContent = "";
      byId("profiles-empty").hidden = true;
      byId("profiles-loading").hidden = true;
      byId("profiles-pagination").hidden = true;
      byId("profile-search-form").reset();
      byId("profile-list-view").classList.remove("is-list-view");
      byId("profiles-grid").classList.remove("is-list");
      listView.hidden = false;
      detailView.hidden = true;
      formView.hidden = true;
      photoPreview.removeAttribute("src");
      photoPreview.hidden = true;
      photoFallback.hidden = false;
      byId("remove-profile-photo").hidden = true;
      byId("profile-conflict-reload").hidden = true;
      if (deleteDialog.open) deleteDialog.close();
    }

    function setMode(mode) {
      state.mode = mode;
      listView.hidden = mode !== "list";
      detailView.hidden = mode !== "detail";
      formView.hidden = mode !== "form";
      if (mode === "detail") byId("profile-detail-back").focus();
      if (mode === "form") byId("profile-full-name").focus();
    }

    function setMessage(text, isError = false) {
      message.textContent = text || "";
      message.classList.toggle("is-error", Boolean(isError));
    }

    function buildCard(summary) {
      const card = textElement("button", "profile-card");
      card.type = "button";
      card.setAttribute("aria-label", `Open profile: ${summary.full_name}`);
      const imageUrl = safePhotoUrl(summary.photo_url);
      if (imageUrl) {
        const image = textElement("img", "profile-card-photo");
        image.src = imageUrl;
        image.alt = `Photograph of ${summary.full_name}`;
        card.append(image);
      } else {
        card.append(textElement("span", "profile-avatar", initials(summary.full_name)));
      }

      const copy = textElement("span", "profile-card-copy");
      copy.append(textElement("span", "profile-card-name", displayName(summary)));
      const metadata = [
        summary.relationship_category,
        summary.occupation,
        summary.organization,
        summary.city,
      ]
        .filter((value) => typeof value === "string" && value.trim());
      if (metadata.length) {
        copy.append(textElement("span", "profile-card-meta", metadata.join(" · ")));
      }
      if (summary.favorite) copy.append(textElement("span", "profile-favorite", "★ Favorite"));
      if (Array.isArray(summary.tags) && summary.tags.length) {
        copy.append(textElement("span", "profile-card-tags", summary.tags.join(" · ")));
      }
      card.append(copy);
      card.addEventListener("click", () => void openProfile(summary.profile_id));
      const wrapper = textElement("article", "profile-card-shell");
      wrapper.append(card);
      const favorite = textElement(
        "button",
        `profile-card-favorite${summary.favorite ? " is-favorite" : ""}`,
        summary.favorite ? "★" : "☆",
      );
      favorite.type = "button";
      favorite.setAttribute(
        "aria-label",
        summary.favorite ? `Remove ${summary.full_name} from favorites` : `Add ${summary.full_name} to favorites`,
      );
      favorite.setAttribute("aria-pressed", String(summary.favorite === true));
      favorite.addEventListener("click", () => void setFavorite(summary));
      wrapper.append(favorite);
      return wrapper;
    }

    function renderCollection() {
      const grid = byId("profiles-grid");
      grid.replaceChildren();
      const profiles = sortedProfiles();
      const pageCount = Math.max(1, Math.ceil(profiles.length / PAGE_SIZE));
      state.page = Math.min(state.page, pageCount);
      const pageProfiles = profiles.slice((state.page - 1) * PAGE_SIZE, state.page * PAGE_SIZE);
      for (const summary of pageProfiles) grid.append(buildCard(summary));
      grid.classList.toggle("is-list", state.view === "list");
      byId("profiles-empty").hidden = state.profiles.length !== 0 || state.busy;
      state.hasMore = state.page < pageCount;
      byId("profiles-pagination").hidden = pageCount <= 1;
      byId("profiles-previous").disabled = state.page <= 1 || state.busy;
      byId("profiles-next").disabled = !state.hasMore || state.busy;
      byId("profiles-page-label").textContent = `Page ${state.page} of ${pageCount}`;
      byId("profile-search-more").hidden =
        state.scanComplete || state.scanBlocked || !state.scanCursor || state.busy;
      byId("profile-search-cancel").hidden = !state.busy;
      updateSearchStatus();
    }

    async function handleRequestError(error, epoch, defaultMessage) {
      if (epoch !== state.epoch || !state.active) return;
      if (error && error.status === 401 && callbacks && callbacks.onUnauthorized) {
        const signedOut = await callbacks.onUnauthorized(error);
        if (signedOut || epoch !== state.epoch) return;
      }
      if (error && error.status === 423) {
        clearSensitiveState();
        if (callbacks && callbacks.onLocked) await callbacks.onLocked();
        return;
      }
      setMessage(
        error && error.status === 409 && error.code === "profile_unavailable"
          ? "This profile could not be safely read. No profile information was changed."
          : error && error.message
            ? error.message
            : defaultMessage,
        true,
      );
    }

    function sortedProfiles() {
      const profiles = [...state.profiles];
      const sort = state.searchCriteria?.sort || "updated_newest";
      const byName = (left, right) =>
        nameCollator.compare(displayName(left), displayName(right)) ||
        left.profile_id.localeCompare(right.profile_id);
      profiles.sort((left, right) => {
        if (sort === "name_asc") return byName(left, right);
        if (sort === "name_desc") return byName(right, left);
        if (sort === "favorites_first" && left.favorite !== right.favorite) {
          return Number(right.favorite) - Number(left.favorite);
        }
        const field = sort.startsWith("created_") ? "created_at" : "modified_at";
        const dateOrder = String(left[field] || "").localeCompare(String(right[field] || ""));
        const direction = sort.endsWith("_oldest") ? 1 : -1;
        return dateOrder * direction || byName(left, right);
      });
      return profiles;
    }

    function updateSearchStatus() {
      const resultCount = state.profiles.length;
      const scanned = state.lastScanned || 0;
      if (state.scanComplete) {
        byId("profile-search-status").textContent =
          `${resultCount} ${resultCount === 1 ? "profile" : "profiles"} found. Private scan complete.`;
        byId("profile-scan-note").hidden = true;
      } else if (state.searchCriteria && scanned > 0) {
        byId("profile-search-status").textContent =
          `${resultCount} ${resultCount === 1 ? "match" : "matches"} in the scanned profiles.`;
        byId("profile-scan-note").textContent = state.scanBlocked
          ? `Scan stopped at the safe limit (${scanned.toLocaleString()} profiles). Results are incomplete; narrow your search to continue safely.`
          : `Incomplete scan: ${scanned.toLocaleString()} profiles checked. Continue to search the next batch. Collection changes during a scan may require starting again.`;
        byId("profile-scan-note").hidden = false;
      } else if (state.searchCriteria) {
        byId("profile-search-status").textContent = state.busy
          ? "Searching encrypted profiles…"
          : state.scanStarted
            ? "Scan stopped before its first batch. Submit again to restart the private scan."
            : "Submit a search to scan the encrypted collection.";
        byId("profile-scan-note").hidden = true;
      } else {
        byId("profile-search-status").textContent = "";
        byId("profile-scan-note").hidden = true;
      }
    }

    function readSearchCriteria() {
      const query = byId("profile-search-query").value.trim();
      const tags = byId("profile-filter-tags").value
        .split(/[,\r\n]/)
        .map((tag) => tag.trim())
        .filter(Boolean);
      if (tags.length > 30) {
        throw new Error("Use no more than 30 tags in one search.");
      }
      const optional = (id) => byId(id).value.trim() || null;
      const nullableBoolean = (id) => {
        const value = byId(id).value;
        return value === "" ? null : value === "true";
      };
      return {
        query: query || null,
        sort: byId("profile-sort").value,
        filters: {
          relationship_category: optional("profile-filter-category"),
          favorite: nullableBoolean("profile-filter-favorite"),
          tags,
          occupation: optional("profile-filter-occupation"),
          organization: optional("profile-filter-organization"),
          city: optional("profile-filter-city"),
          has_photo: nullableBoolean("profile-filter-photo"),
          created_after: optional("profile-filter-created-after"),
          created_before: optional("profile-filter-created-before"),
          modified_after: optional("profile-filter-modified-after"),
          modified_before: optional("profile-filter-modified-before"),
        },
      };
    }

    function renderRecentList(containerId, items) {
      const container = byId(containerId);
      container.replaceChildren();
      if (!Array.isArray(items) || items.length === 0) {
        container.append(textElement("p", "profile-recent-empty", "Nothing here yet."));
        return;
      }
      for (const profile of items) {
        const item = textElement("button", "profile-recent-item");
        item.type = "button";
        item.append(textElement("span", "profile-recent-name", displayName(profile)));
        const details = [profile.relationship_category, profile.occupation, profile.organization]
          .filter((value) => typeof value === "string" && value.trim());
        if (details.length) item.append(textElement("span", "profile-recent-meta", details.join(" · ")));
        item.addEventListener("click", () => void openProfile(profile.profile_id));
        container.append(item);
      }
    }

    function addOrganizationChip(container, name, count, activate) {
      const button = textElement("button", "organization-chip");
      button.type = "button";
      button.append(textElement("span", "organization-chip-name", name));
      button.append(textElement("span", "organization-chip-count", count));
      button.addEventListener("click", activate);
      container.append(button);
    }

    function summaryForProfile(profile) {
      const basic = profile.basic || {};
      const personal = profile.personal || {};
      const professional = profile.professional || {};
      return {
        profile_id: profile.profile_id,
        revision: profile.revision,
        full_name: basic.full_name,
        preferred_name: basic.preferred_name,
        photo_url: basic.photo ? `/api/profiles/${profile.profile_id}/photo` : null,
        relationship_category: personal.relationship_category,
        occupation: professional.occupation,
        organization: professional.organization,
        city: profile.contact?.current_city,
        favorite: personal.favorite === true,
        tags: personal.tags || [],
        created_at: profile.created_at,
        modified_at: profile.modified_at,
      };
    }

    function renderDashboard(result) {
      const statistics = result.statistics || {};
      byId("profile-stat-total").textContent = String(statistics.total_profiles ?? 0);
      byId("profile-stat-favorites").textContent = String(statistics.favorite_profiles ?? 0);
      byId("profile-stat-categories").textContent = String(statistics.categories ?? 0);
      byId("profile-stat-tags").textContent = String(statistics.tags ?? 0);
      byId("profile-stat-photos").textContent = String(statistics.profiles_with_photos ?? 0);

      const categorySelect = byId("profile-filter-category");
      const selectedCategory = categorySelect.value;
      categorySelect.replaceChildren(textElement("option", "", "Any category"));
      categorySelect.firstElementChild.value = "";
      const categoryContainer = byId("profile-category-chips");
      categoryContainer.replaceChildren();
      for (const category of result.category_counts || []) {
        const option = textElement("option", "", category.name);
        option.value = category.name;
        categorySelect.append(option);
        addOrganizationChip(categoryContainer, category.name, category.count, () => {
          categorySelect.value = category.name;
          byId("profile-filter-panel").open = true;
          void startSearch();
        });
      }
      if ([...categorySelect.options].some((option) => option.value === selectedCategory)) {
        categorySelect.value = selectedCategory;
      }

      const tagContainer = byId("profile-tag-chips");
      tagContainer.replaceChildren();
      for (const tag of result.tag_counts || []) {
        addOrganizationChip(tagContainer, tag.name, tag.count, () => {
          const input = byId("profile-filter-tags");
          const current = input.value.split(/[,\r\n]/).map((value) => value.trim()).filter(Boolean);
          if (!current.some((value) => value.toLocaleLowerCase() === tag.name.toLocaleLowerCase())) {
            current.push(tag.name);
            input.value = current.join(", ");
          }
          byId("profile-filter-panel").open = true;
          void startSearch();
        });
      }
      renderRecentList("profile-recent-updated", result.recently_updated);
      renderRecentList("profile-recent-created", result.recently_created);
      byId("profile-overview-status").textContent = "";
    }

    async function loadDashboard() {
      const epoch = state.epoch;
      const requestId = ++state.dashboardRequest;
      if (state.dashboardController) state.dashboardController.abort();
      const controller = new AbortController();
      state.dashboardController = controller;
      byId("profile-overview-status").textContent = "Decrypting a bounded overview…";
      try {
        const result = await api.get("/profiles/dashboard", { signal: controller.signal });
        if (epoch !== state.epoch || requestId !== state.dashboardRequest || !state.active) return;
        if (!result || !result.statistics) throw new Error("The profile overview could not be read.");
        renderDashboard(result);
      } catch (error) {
        if (error?.name === "AbortError" || epoch !== state.epoch) return;
        byId("profile-overview-status").textContent = error?.message || "The private overview is unavailable.";
        if (error?.status === 423) {
          await handleRequestError(error, epoch, "The vault locked while loading the overview.");
        }
      } finally {
        if (epoch === state.epoch && requestId === state.dashboardRequest) {
          state.dashboardController = null;
          if (byId("profile-overview-status").textContent === "Decrypting a bounded overview…") {
            byId("profile-overview-status").textContent = "";
          }
        }
      }
    }

    async function requestSearchPage(append) {
      if (!state.active || !state.searchCriteria || state.busy) return;
      const epoch = state.epoch;
      const requestId = ++state.listRequest;
      const controller = new AbortController();
      state.searchController = controller;
      state.busy = true;
      state.scanBlocked = false;
      byId("profiles-loading").hidden = false;
      if (!append) {
        byId("profiles-empty").hidden = true;
        byId("profiles-grid").replaceChildren();
      }
      setMessage("");
      renderCollection();
      updateSearchStatus();
      try {
        const request = { ...state.searchCriteria };
        if (append && state.scanCursor) request.cursor = state.scanCursor;
        const result = await api.post("/profiles/search", request, { signal: controller.signal });
        if (epoch !== state.epoch || requestId !== state.listRequest || !state.active) return;
        if (
          !result ||
          !Array.isArray(result.items) ||
          typeof result.complete !== "boolean" ||
          !Number.isInteger(result.scanned_count)
        ) {
          throw new Error("The private search returned an incomplete response.");
        }
        const merged = append ? new Map(state.profiles.map((item) => [item.profile_id, item])) : new Map();
        for (const item of result.items) merged.set(item.profile_id, item);
        state.profiles = [...merged.values()];
        state.lastScanned = result.scanned_count;
        state.scanComplete = result.complete;
        state.scanCursor = result.complete ? null : result.next_cursor;
        state.page = append ? state.page : 1;
        if (!result.complete && typeof result.next_cursor !== "string") {
          state.scanBlocked = true;
        }
        renderCollection();
      } catch (error) {
        if (error?.name === "AbortError" || epoch !== state.epoch) return;
        if (error?.code === "profile_search_scan_limit") {
          state.scanBlocked = true;
          state.scanCursor = null;
          updateSearchStatus();
        }
        await handleRequestError(error, epoch, "The encrypted profile search could not be completed.");
      } finally {
        if (epoch === state.epoch && requestId === state.listRequest) {
          state.busy = false;
          state.searchController = null;
          byId("profiles-loading").hidden = true;
          renderCollection();
        }
      }
    }

    async function startSearch(options = {}) {
      if (!state.active || state.busy) return;
      let criteria;
      try {
        criteria = readSearchCriteria();
      } catch (error) {
        setMessage(error.message, true);
        return;
      }
      if (state.searchController) state.searchController.abort();
      state.searchCriteria = criteria;
      state.profiles = [];
      state.page = 1;
      state.scanCursor = null;
      state.scanComplete = false;
      state.scanBlocked = false;
      state.lastScanned = 0;
      state.scanStarted = true;
      if (!options.preserveMode) setMode("list");
      await requestSearchPage(false);
    }

    function stopSearch() {
      if (state.searchController) state.searchController.abort();
      state.searchController = null;
      state.listRequest += 1;
      state.busy = false;
      byId("profiles-loading").hidden = true;
      updateSearchStatus();
      renderCollection();
    }

    async function continueSearch() {
      if (!state.scanCursor || state.busy || state.scanBlocked) return;
      await requestSearchPage(true);
    }

    async function setFavorite(summary) {
      if (state.busy || !state.active || !summary?.profile_id || !summary.revision) return;
      const epoch = state.epoch;
      state.busy = true;
      try {
        const result = await api.patch(
          `/profiles/${encodeURIComponent(summary.profile_id)}/favorite`,
          { expected_revision: summary.revision, favorite: !summary.favorite },
        );
        if (epoch !== state.epoch || !state.active || !result?.profile) return;
        const profile = result.profile;
        const updatedSummary = {
          ...summary,
          revision: profile.revision,
          favorite: profile.personal?.favorite === true,
          modified_at: profile.modified_at,
        };
        state.profiles = state.profiles.map((item) =>
          item.profile_id === updatedSummary.profile_id ? updatedSummary : item,
        );
        if (state.current?.profile_id === profile.profile_id) {
          state.current = profile;
          renderDetail(profile);
        }
        await loadDashboard();
        state.busy = false;
        await startSearch({ preserveMode: true });
      } catch (error) {
        await handleRequestError(error, epoch, "The favorite setting could not be updated.");
      } finally {
        if (epoch === state.epoch) {
          state.busy = false;
          renderCollection();
        }
      }
    }

    function detailSection(title, entries) {
      const filtered = entries.filter((entry) => {
        const value = entry.value;
        return value !== null && value !== undefined &&
          !(typeof value === "string" && !value.trim()) &&
          !(Array.isArray(value) && value.length === 0);
      });
      if (!filtered.length) return null;
      const section = textElement("section", "profile-detail-section");
      section.append(textElement("h4", "", title));
      const list = textElement("dl", "profile-detail-list");
      for (const entry of filtered) {
        const pair = root.document.createElement("div");
        pair.append(textElement("dt", "", entry.label));
        const value = root.document.createElement("dd");
        if (entry.url) {
          const href = safeExternalUrl(String(entry.value));
          if (href) {
            const link = textElement("a", "", entry.text || String(entry.value));
            link.href = href;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            value.append(link);
          } else {
            value.textContent = String(entry.text || entry.value);
          }
        } else {
          value.textContent = Array.isArray(entry.value)
            ? entry.value.join(", ")
            : String(entry.value);
        }
        pair.append(value);
        list.append(pair);
      }
      section.append(list);
      return section;
    }

    function renderDetail(profile) {
      detailContent.replaceChildren();
      const basic = profile.basic || {};
      const personal = profile.personal || {};
      const photoUrl = safeImageData(basic.photo);
      const heading = textElement("div", "profile-detail-heading");
      if (photoUrl) {
        const photo = textElement("img", "profile-avatar profile-detail-photo");
        photo.src = photoUrl;
        photo.alt = `Photograph of ${basic.full_name}`;
        heading.append(photo);
      } else {
        heading.append(textElement("span", "profile-avatar profile-avatar-large", initials(basic.full_name)));
      }
      const title = root.document.createElement("div");
      title.append(textElement("h3", "", displayName(basic)));
      if (personal.relationship_category) {
        title.append(textElement("p", "", personal.relationship_category));
      }
      if (profile.professional && profile.professional.occupation) {
        title.append(textElement("p", "", profile.professional.occupation));
      }
      if (personal.favorite) title.append(textElement("p", "profile-favorite", "★ Favorite"));
      heading.append(title);
      detailContent.append(heading);

      const actions = textElement("div", "profile-detail-actions");
      const edit = textElement("button", "button button-secondary", "Edit profile");
      edit.type = "button";
      edit.addEventListener("click", () => showEditor(profile));
      const favorite = textElement(
        "button",
        "button button-secondary",
        personal.favorite ? "Remove favorite" : "Add favorite",
      );
      favorite.type = "button";
      favorite.setAttribute("aria-pressed", String(personal.favorite === true));
      favorite.addEventListener("click", () => void setFavorite(summaryForProfile(profile)));
      const remove = textElement("button", "button button-danger", "Delete profile");
      remove.type = "button";
      remove.addEventListener("click", () => {
        byId("profile-delete-dialog").showModal();
        byId("cancel-profile-delete").focus();
      });
      const share = textElement("button", "button button-secondary", "Share snapshot");
      share.type = "button";
      share.addEventListener("click", () => {
        if (callbacks && typeof callbacks.onShare === "function") callbacks.onShare(profile);
      });
      actions.append(edit, favorite, share, remove);
      detailContent.append(actions);

      const exportPanel = textElement("details", "contact-export");
      exportPanel.append(textElement("summary", "", "Export contact (.vcf)"));
      exportPanel.append(textElement("p", "", "Downloads an unencrypted contact file with the name, phone numbers, email addresses, organization, job title and website. Keep the file private."));
      const download = textElement("button", "button button-secondary", "Download contact file");
      download.type = "button";
      download.addEventListener("click", () => {
        if (!state.active || state.mode !== "detail" || state.current !== profile) return;
        try {
          const blob = new root.Blob([formatVCard(profile)], { type: "text/vcard;charset=utf-8" });
          const url = root.URL.createObjectURL(blob);
          const link = root.document.createElement("a");
          link.href = url;
          link.download = "persona-contact.vcf";
          root.document.body.append(link);
          try { link.click(); } finally {
            link.remove();
            root.setTimeout(() => root.URL.revokeObjectURL(url), 1000);
          }
          setMessage("Contact download requested. The file is unencrypted.");
        } catch (_error) {
          setMessage("The contact file could not be downloaded.", true);
        }
      });
      exportPanel.append(download);
      detailContent.append(exportPanel);

      const contact = profile.contact || {};
      const professional = profile.professional || {};
      const social = profile.social || {};
      const basicEntries = [
        ["Date of birth", basic.date_of_birth],
        ["Birthplace", basic.birthplace],
        ["Pronouns", basic.pronouns],
        ["Nationality", basic.nationality],
      ].map(([label, value]) => ({ label, value }));
      const contactEntries = [
        { label: "Phone numbers", value: contact.phone_numbers },
        { label: "Email addresses", value: contact.email_addresses },
        { label: "Current city", value: contact.current_city },
        { label: "Address", value: contact.address },
        { label: "Country", value: contact.country },
        { label: "Personal website", value: contact.personal_website, url: true },
      ];
      const professionalEntries = [
        ["Occupation", professional.occupation],
        ["Organization", professional.organization],
        ["Job title", professional.job_title],
        ["Educational institution", professional.educational_institution],
        ["Education", professional.education],
        ["Skills", professional.skills],
        ["Professional interests", professional.professional_interests],
      ].map(([label, value]) => ({ label, value }));
      const socialEntries = [
        ["LinkedIn", social.linkedin],
        ["GitHub", social.github],
        ["Instagram", social.instagram],
        ["Facebook", social.facebook],
      ].map(([label, value]) => ({ label, value, url: true }));
      if (Array.isArray(social.other)) {
        for (const link of social.other) {
          socialEntries.push({ label: link.label, value: link.url, url: true });
        }
      }
      const personalEntries = [
        { label: "Relationship category", value: personal.relationship_category },
        { label: "Interests", value: personal.interests },
        { label: "Hobbies", value: personal.hobbies },
        {
          label: "Important dates",
          value: Array.isArray(personal.important_dates)
            ? personal.important_dates.map((date) => `${date.label}: ${date.date}`)
            : [],
        },
        { label: "Tags", value: personal.tags },
      ];
      for (const section of [
        detailSection("Basic information", basicEntries),
        detailSection("Contact information", contactEntries),
        detailSection("Professional information", professionalEntries),
        detailSection("Social links", socialEntries),
        detailSection("Interests and relationships", personalEntries),
      ]) {
        if (section) detailContent.append(section);
      }
      if (personal.notes) {
        const notes = textElement("section", "profile-detail-section");
        notes.append(textElement("h4", "", "Personal notes"));
        notes.append(textElement("p", "profile-notes", personal.notes));
        detailContent.append(notes);
      }
      const timestamps = detailSection("Vault record", [
        { label: "Created", value: profile.created_at },
        { label: "Last modified", value: profile.modified_at },
      ]);
      if (timestamps) detailContent.append(timestamps);
    }

    async function openProfile(id) {
      const epoch = state.epoch;
      setMessage("");
      state.busy = true;
      try {
        const result = await api.get(`/profiles/${encodeURIComponent(id)}`);
        if (epoch !== state.epoch || !state.active) return;
        if (!result || !result.profile) throw new Error("The profile could not be opened.");
        state.current = result.profile;
        renderDetail(result.profile);
        setMode("detail");
      } catch (error) {
        await handleRequestError(error, epoch, "The profile could not be opened.");
      } finally {
        if (epoch === state.epoch) state.busy = false;
      }
    }

    function setField(id, value) {
      byId(id).value = value || "";
    }

    function setPhotoPreview(dataBase64, objectUrl = null) {
      clearPreviewUrl();
      state.photoBase64 = dataBase64 || null;
      state.previewUrl = objectUrl;
      const dataUrl = objectUrl || (
        state.photoBase64 ? `data:image/jpeg;base64,${state.photoBase64}` : null
      );
      photoPreview.hidden = !dataUrl;
      photoFallback.hidden = Boolean(dataUrl);
      byId("remove-profile-photo").hidden = !dataUrl;
      if (dataUrl) photoPreview.src = dataUrl;
      else photoPreview.removeAttribute("src");
    }

    function showEditor(profile = null) {
      state.current = profile;
      form.reset();
      formError.textContent = "";
      byId("profile-conflict-reload").hidden = true;
      const basic = profile ? profile.basic || {} : {};
      const contact = profile ? profile.contact || {} : {};
      const professional = profile ? profile.professional || {} : {};
      const social = profile ? profile.social || {} : {};
      const personal = profile ? profile.personal || {} : {};
      setField("profile-full-name", basic.full_name);
      setField("profile-preferred-name", basic.preferred_name);
      setField("profile-date-of-birth", basic.date_of_birth);
      setField("profile-birthplace", basic.birthplace);
      setField("profile-pronouns", basic.pronouns);
      setField("profile-nationality", basic.nationality);
      setField("profile-phones", (contact.phone_numbers || []).join("\n"));
      setField("profile-emails", (contact.email_addresses || []).join("\n"));
      setField("profile-city", contact.current_city);
      setField("profile-address", contact.address);
      setField("profile-country", contact.country);
      setField("profile-website", contact.personal_website);
      setField("profile-occupation", professional.occupation);
      setField("profile-organization", professional.organization);
      setField("profile-job-title", professional.job_title);
      setField("profile-education-institution", professional.educational_institution);
      setField("profile-education", professional.education);
      setField("profile-skills", (professional.skills || []).join("\n"));
      setField("profile-professional-interests", (professional.professional_interests || []).join("\n"));
      setField("profile-linkedin", social.linkedin);
      setField("profile-github", social.github);
      setField("profile-instagram", social.instagram);
      setField("profile-facebook", social.facebook);
      setField(
        "profile-other-social",
        (social.other || []).map((link) => `${link.label} | ${link.url}`).join("\n"),
      );
      setField("profile-relationship", personal.relationship_category);
      setField("profile-interests", (personal.interests || []).join("\n"));
      setField("profile-hobbies", (personal.hobbies || []).join("\n"));
      setField(
        "profile-important-dates",
        (personal.important_dates || []).map((date) => `${date.label} | ${date.date}`).join("\n"),
      );
      setField("profile-tags", (personal.tags || []).join("\n"));
      byId("profile-favorite").checked = personal.favorite === true;
      setField("profile-notes", personal.notes);
      const photoData = basic.photo && basic.photo.mime_type === "image/jpeg"
        ? basic.photo.data_base64
        : null;
      setPhotoPreview(photoData);
      byId("profile-form-title").textContent = profile ? "Edit profile" : "Add profile";
      byId("save-profile-button").textContent = profile ? "Save changes" : "Save profile";
      setDirty(false);
      setMode("form");
    }

    function collectProfile() {
      const otherSocial = labelledLines(byId("profile-other-social").value);
      const importantDates = labelledLines(byId("profile-important-dates").value);
      if (!otherSocial || !importantDates) return null;
      for (const item of importantDates) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(item.url)) return null;
        item.date = item.url;
        delete item.url;
      }
      const optional = (id) => byId(id).value.trim() || null;
      return {
        basic: {
          full_name: byId("profile-full-name").value.trim(),
          preferred_name: optional("profile-preferred-name"),
          photo: state.photoBase64 ? { data_base64: state.photoBase64 } : null,
          date_of_birth: optional("profile-date-of-birth"),
          birthplace: optional("profile-birthplace"),
          pronouns: optional("profile-pronouns"),
          nationality: optional("profile-nationality"),
        },
        contact: {
          phone_numbers: listLines(byId("profile-phones").value),
          email_addresses: listLines(byId("profile-emails").value),
          current_city: optional("profile-city"),
          address: optional("profile-address"),
          country: optional("profile-country"),
          personal_website: optional("profile-website"),
        },
        professional: {
          occupation: optional("profile-occupation"),
          organization: optional("profile-organization"),
          job_title: optional("profile-job-title"),
          educational_institution: optional("profile-education-institution"),
          education: optional("profile-education"),
          skills: listLines(byId("profile-skills").value),
          professional_interests: listLines(byId("profile-professional-interests").value),
        },
        social: {
          linkedin: optional("profile-linkedin"),
          github: optional("profile-github"),
          instagram: optional("profile-instagram"),
          facebook: optional("profile-facebook"),
          other: otherSocial,
        },
        personal: {
          relationship_category: optional("profile-relationship"),
          interests: listLines(byId("profile-interests").value),
          hobbies: listLines(byId("profile-hobbies").value),
          important_dates: importantDates.map((date) => ({ label: date.label, date: date.date })),
          tags: listLines(byId("profile-tags").value),
          favorite: byId("profile-favorite").checked,
          notes: optional("profile-notes"),
        },
      };
    }

    async function saveProfile(event) {
      event.preventDefault();
      if (state.busy || state.photoProcessing || !state.active || !form.reportValidity()) return;
      const input = collectProfile();
      if (!input) {
        formError.textContent = "Enter each custom social link and important date as Label | value.";
        return;
      }
      const epoch = state.epoch;
      state.busy = true;
      byId("save-profile-button").disabled = true;
      byId("cancel-profile-form").disabled = true;
      formError.textContent = "";
      byId("profile-conflict-reload").hidden = true;
      try {
        const result = state.current
          ? await api.put(`/profiles/${encodeURIComponent(state.current.profile_id)}`, {
              expected_revision: state.current.revision,
              profile: input,
            })
          : await api.post("/profiles", { profile: input });
        if (epoch !== state.epoch || !state.active) return;
        state.current = result.profile;
        setDirty(false);
        clearPreviewUrl();
        setMode("detail");
        renderDetail(result.profile);
        await loadDashboard();
        state.busy = false;
        await startSearch({ preserveMode: true });
        if (epoch === state.epoch && state.active) {
          setMode("detail");
          setMessage("Profile saved in your encrypted collection.");
        }
      } catch (error) {
        if (epoch === state.epoch && error && error.status === 409 && error.code === "stale_profile") {
          formError.textContent = "This profile changed in another session. Your edits are still here; reload the latest version before saving again.";
          byId("profile-conflict-reload").hidden = false;
        } else {
          await handleRequestError(error, epoch, "The profile could not be saved.");
        }
      } finally {
        if (epoch === state.epoch) {
          state.busy = false;
          byId("save-profile-button").disabled = false;
          byId("cancel-profile-form").disabled = false;
        }
      }
    }

    function cancelEditor() {
      if (state.dirty && !root.confirm("Discard these unsaved profile changes?")) return;
      setDirty(false);
      clearPreviewUrl();
      if (state.current) {
        renderDetail(state.current);
        setMode("detail");
      } else {
        setMode("list");
      }
    }

    async function deleteProfile() {
      if (!state.current || state.deleteBusy || !state.active) return;
      const epoch = state.epoch;
      state.deleteBusy = true;
      state.busy = true;
      byId("confirm-profile-delete").disabled = true;
      byId("cancel-profile-delete").disabled = true;
      try {
        await api.delete(`/profiles/${encodeURIComponent(state.current.profile_id)}`, {
          expected_revision: state.current.revision,
        });
        if (epoch !== state.epoch || !state.active) return;
        deleteDialog.close();
        state.current = null;
        setMode("list");
        await loadDashboard();
        state.busy = false;
        await startSearch({ preserveMode: true });
        if (epoch === state.epoch && state.active) {
          setMessage("Profile deleted from the active vault database.");
        }
      } catch (error) {
        if (epoch === state.epoch && error && error.status === 409 && error.code === "stale_profile") {
          deleteDialog.close();
          setMessage("The profile changed in another session and was not deleted. Reload it before trying again.", true);
          if (state.current) void openProfile(state.current.profile_id);
        } else {
          await handleRequestError(error, epoch, "The profile could not be deleted.");
        }
      } finally {
        if (epoch === state.epoch) {
          state.deleteBusy = false;
          state.busy = false;
          byId("confirm-profile-delete").disabled = false;
          byId("cancel-profile-delete").disabled = false;
        }
      }
    }

    async function blobBase64(blob) {
      const bytes = new Uint8Array(await blob.arrayBuffer());
      let binary = "";
      for (let offset = 0; offset < bytes.length; offset += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
      }
      return root.btoa(binary);
    }

    function canvasBlob(canvas, quality) {
      return new Promise((resolve, reject) => {
        canvas.toBlob(
          (blob) => blob ? resolve(blob) : reject(new Error("The photo could not be encoded.")),
          "image/jpeg",
          quality,
        );
      });
    }

    async function preparePhoto(file) {
      if (file.size > MAX_SOURCE_PHOTO_BYTES) {
        throw new Error("Choose a photograph no larger than 8 MiB.");
      }
      if (!["image/jpeg", "image/png", "image/webp"].includes(file.type)) {
        throw new Error("Choose a JPEG, PNG or WebP photograph.");
      }
      const bitmap = await root.createImageBitmap(file, { imageOrientation: "from-image" });
      if (
        bitmap.width > MAX_IMAGE_DIMENSION ||
        bitmap.height > MAX_IMAGE_DIMENSION ||
        bitmap.width * bitmap.height > MAX_IMAGE_PIXELS
      ) {
        bitmap.close();
        throw new Error("The photograph dimensions exceed the supported limit.");
      }
      let scale = Math.min(1, 1024 / bitmap.width, 1024 / bitmap.height);
      try {
        for (let resizeAttempt = 0; resizeAttempt < 5; resizeAttempt += 1) {
          const canvas = root.document.createElement("canvas");
          canvas.width = Math.max(1, Math.floor(bitmap.width * scale));
          canvas.height = Math.max(1, Math.floor(bitmap.height * scale));
          const context = canvas.getContext("2d", { alpha: false });
          if (!context) throw new Error("Photo preview is not available in this browser.");
          context.fillStyle = "#ffffff";
          context.fillRect(0, 0, canvas.width, canvas.height);
          context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
          for (const quality of [0.84, 0.74, 0.64, 0.54]) {
            const blob = await canvasBlob(canvas, quality);
            if (blob.size <= MAX_PHOTO_BYTES) {
              const dataBase64 = await blobBase64(blob);
              return { dataBase64, blob };
            }
          }
          canvas.width = 0;
          canvas.height = 0;
          scale *= 0.8;
        }
      } finally {
        bitmap.close();
      }
      throw new Error("The photograph could not be compressed to the safe size limit.");
    }

    async function selectPhoto() {
      const file = photoInput.files && photoInput.files[0];
      if (!file) return;
      const epoch = state.epoch;
      formError.textContent = "";
      state.photoProcessing = true;
      photoInput.disabled = true;
      byId("save-profile-button").disabled = true;
      try {
        const photo = await preparePhoto(file);
        if (epoch !== state.epoch || !state.active) return;
        setPhotoPreview(photo.dataBase64, root.URL.createObjectURL(photo.blob));
        setDirty(true);
      } catch (error) {
        if (epoch === state.epoch && state.active) {
          formError.textContent = error && error.message
            ? error.message
            : "The selected photograph could not be processed.";
          photoInput.value = "";
        }
      } finally {
        if (epoch === state.epoch) {
          state.photoProcessing = false;
          photoInput.disabled = false;
          byId("save-profile-button").disabled = false;
        }
      }
    }

    async function refreshLatestProfile() {
      if (!state.current || state.busy) return;
      if (state.dirty && !root.confirm("Reloading replaces your unsaved edits with the latest profile. Continue?")) {
        return;
      }
      await openProfile(state.current.profile_id);
    }

    function activate() {
      if (state.active) return;
      state.active = true;
      setMode("list");
      void loadDashboard();
      void startSearch();
    }

    byId("add-profile-button").addEventListener("click", () => {
      state.current = null;
      showEditor(null);
    });
    byId("profile-detail-back").addEventListener("click", () => {
      setMode("list");
      byId("add-profile-button").focus();
    });
    byId("profiles-previous").addEventListener("click", () => {
      if (state.page > 1 && !state.busy) {
        state.page -= 1;
        renderCollection();
      }
    });
    byId("profiles-next").addEventListener("click", () => {
      if (state.hasMore && !state.busy) {
        state.page += 1;
        renderCollection();
      }
    });
    byId("profile-search-form").addEventListener("submit", (event) => {
      event.preventDefault();
      void startSearch();
    });
    byId("profile-search-more").addEventListener("click", () => void continueSearch());
    byId("profile-search-cancel").addEventListener("click", stopSearch);
    byId("profile-filter-clear").addEventListener("click", () => {
      for (const id of [
        "profile-filter-category",
        "profile-filter-favorite",
        "profile-filter-photo",
        "profile-filter-tags",
        "profile-filter-occupation",
        "profile-filter-organization",
        "profile-filter-city",
        "profile-filter-created-after",
        "profile-filter-created-before",
        "profile-filter-modified-after",
        "profile-filter-modified-before",
      ]) byId(id).value = "";
      byId("profile-sort").value = "updated_newest";
      void startSearch();
    });
    byId("profile-grid-view").addEventListener("click", () => {
      state.view = "grid";
      byId("profile-grid-view").setAttribute("aria-pressed", "true");
      byId("profile-list-view-button").setAttribute("aria-pressed", "false");
      renderCollection();
    });
    byId("profile-list-view-button").addEventListener("click", () => {
      state.view = "list";
      byId("profile-grid-view").setAttribute("aria-pressed", "false");
      byId("profile-list-view-button").setAttribute("aria-pressed", "true");
      renderCollection();
    });
    byId("cancel-profile-form").addEventListener("click", cancelEditor);
    form.addEventListener("submit", (event) => void saveProfile(event));
    form.addEventListener("input", () => {
      if (!state.busy) setDirty(true);
    });
    photoInput.addEventListener("change", () => void selectPhoto());
    byId("remove-profile-photo").addEventListener("click", () => {
      setPhotoPreview(null);
      photoInput.value = "";
      setDirty(true);
    });
    byId("cancel-profile-delete").addEventListener("click", () => {
      if (!state.deleteBusy) deleteDialog.close();
    });
    byId("confirm-profile-delete").addEventListener("click", () => void deleteProfile());
    byId("profile-conflict-reload").addEventListener("click", () => void refreshLatestProfile());
    deleteDialog.addEventListener("click", (event) => {
      if (event.target === deleteDialog && !state.deleteBusy) deleteDialog.close();
    });

    return Object.freeze({
      activate,
      clear: clearSensitiveState,
      refresh() {
        if (state.active && !state.busy) {
          void loadDashboard();
          void startSearch({ preserveMode: true });
        }
      },
    });
  }

  if (typeof module === "object" && module.exports) module.exports = { formatVCard };
  root.PersonaProfiles = Object.freeze({ create });
})(globalThis);
