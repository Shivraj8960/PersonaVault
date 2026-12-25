(function exposePersonaSharing(root) {
  "use strict";

  const byId = (id) => root.document.getElementById(id);
  const FIELD_LABELS = Object.freeze({
    basic: "Basic information",
    photo: "Photograph",
    contact: "Contact information",
    professional: "Professional information",
    social_links: "Social links",
    interests: "Interests and important dates",
    relationship_information: "Relationship information",
    tags: "Tags",
    personal_notes: "Personal notes",
  });

  function textElement(tagName, className, text) {
    const element = root.document.createElement(tagName);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = String(text);
    return element;
  }

  function create(api, callbacks) {
    const state = {
      active: false,
      epoch: 0,
      sourceProfileId: null,
      createController: null,
      listController: null,
      snapshotController: null,
      preview: null,
      snapshot: null,
      snapshotShareId: null,
      outgoing: [],
      incoming: [],
    };

    const createDialog = byId("share-create-dialog");
    const createForm = byId("share-create-form");
    const createStatus = byId("share-create-status");
    const createButton = byId("confirm-share-create");
    const previewButton = byId("preview-share");
    const previewPanel = byId("share-preview");
    const previewContent = byId("share-preview-content");
    const snapshotDialog = byId("shared-snapshot-dialog");
    const snapshotContent = byId("shared-snapshot-content");
    const outgoingList = byId("sharing-outgoing");
    const incomingList = byId("sharing-incoming");
    const sharingStatus = byId("sharing-status");

    function setStatus(element, message, isError = false) {
      element.textContent = message || "";
      element.classList.toggle("is-error", Boolean(isError));
    }

    function current(epoch) {
      return state.active && state.epoch === epoch;
    }

    function clearPreview() {
      state.preview = null;
      previewContent.replaceChildren();
      previewPanel.hidden = true;
      createButton.disabled = true;
    }

    function resetCreateDialog() {
      if (state.createController) state.createController.abort();
      state.createController = null;
      state.sourceProfileId = null;
      createForm.reset();
      clearPreview();
      setStatus(createStatus, "");
      for (const button of [previewButton, createButton]) button.disabled = false;
    }

    function clearSensitiveState() {
      state.epoch += 1;
      state.active = false;
      state.sourceProfileId = null;
      state.preview = null;
      state.snapshot = null;
      state.snapshotShareId = null;
      state.outgoing = [];
      state.incoming = [];
      for (const controller of [
        state.createController,
        state.listController,
        state.snapshotController,
      ]) {
        if (controller) controller.abort();
      }
      state.createController = null;
      state.listController = null;
      state.snapshotController = null;
      if (createDialog.open) createDialog.close();
      if (snapshotDialog.open) snapshotDialog.close();
      createForm.reset();
      createStatus.textContent = "";
      previewContent.replaceChildren();
      previewPanel.hidden = true;
      createButton.disabled = true;
      snapshotContent.replaceChildren();
      byId("shared-snapshot-owner").textContent = "";
      sharingStatus.textContent = "";
      outgoingList.replaceChildren(textElement("p", "small-status", "No outgoing shares."));
      incomingList.replaceChildren(textElement("p", "small-status", "No incoming shares."));
    }

    function selectedFields() {
      const selection = {};
      for (const field of Object.keys(FIELD_LABELS)) {
        selection[field] = createForm.elements.namedItem(field).checked;
      }
      return selection;
    }

    function expirationValue() {
      const value = byId("share-expires-at").value;
      if (!value) return null;
      const date = new Date(value);
      if (!Number.isFinite(date.getTime())) throw new Error("Choose a valid expiry date.");
      return `${date.toISOString().slice(0, 19)}Z`;
    }

    function renderPreview(snapshot) {
      previewContent.replaceChildren();
      const fields = snapshot && snapshot.fields;
      if (!fields || typeof fields !== "object") {
        throw new Error("The server could not create a safe preview.");
      }
      for (const [key, value] of Object.entries(fields)) {
        if (!Object.prototype.hasOwnProperty.call(FIELD_LABELS, key)) continue;
        const section = textElement("section", "share-preview-section");
        section.append(textElement("h5", "", FIELD_LABELS[key]));
        if (key === "photo") {
          section.append(textElement("p", "", "One JPEG photograph will be included."));
        } else {
          const pre = textElement("pre", "share-preview-value");
          pre.textContent = JSON.stringify(value, null, 2);
          section.append(pre);
        }
        previewContent.append(section);
      }
      if (!previewContent.childElementCount) {
        previewContent.append(textElement("p", "small-status", "No fields were selected."));
      }
      previewPanel.hidden = false;
    }

    function open(profile) {
      if (!state.active || !profile || typeof profile.profile_id !== "string") return;
      state.sourceProfileId = profile.profile_id;
      createForm.reset();
      clearPreview();
      setStatus(createStatus, "");
      const name = profile.basic && profile.basic.full_name
        ? profile.basic.full_name
        : "profile";
      byId("share-create-title").textContent = `Share ${name}`;
      createDialog.showModal();
      byId("share-recipient-username").focus();
    }

    async function requestPreview() {
      if (!state.active || !state.sourceProfileId || !createForm.reportValidity()) return;
      const selection = selectedFields();
      if (!Object.values(selection).some(Boolean)) {
        setStatus(createStatus, "Select at least one field to preview.", true);
        clearPreview();
        return;
      }
      if (state.createController) state.createController.abort();
      const controller = new AbortController();
      state.createController = controller;
      const epoch = state.epoch;
      previewButton.disabled = true;
      createButton.disabled = true;
      setStatus(createStatus, "Creating a server-projected preview…");
      try {
        const response = await api.post(
          `/profiles/${encodeURIComponent(state.sourceProfileId)}/shares/preview`,
          {
            recipient_username: byId("share-recipient-username").value,
            selection,
          },
          { signal: controller.signal },
        );
        if (!current(epoch)) return;
        renderPreview(response.preview);
        state.preview = {
          sourceProfileId: state.sourceProfileId,
          recipientUsername: byId("share-recipient-username").value,
          selection: JSON.stringify(selection),
          expiresAt: byId("share-expires-at").value,
        };
        createButton.disabled = false;
        setStatus(createStatus, "Review the preview. Confirming sends this exact field selection.");
      } catch (error) {
        if (!current(epoch) || error?.name === "AbortError") return;
        clearPreview();
        setStatus(
          createStatus,
          error?.status === 404
            ? "The recipient could not be used for sharing."
            : error?.message || "A safe preview could not be created.",
          true,
        );
        await handleRequestError(error, epoch);
      } finally {
        if (state.createController === controller) state.createController = null;
        if (current(epoch)) previewButton.disabled = false;
      }
    }

    async function createShare() {
      if (!state.active || !state.sourceProfileId || !state.preview || !createForm.reportValidity()) return;
      const selection = selectedFields();
      let expiry;
      try {
        expiry = expirationValue();
      } catch (error) {
        setStatus(createStatus, error.message || "Choose a valid expiry date.", true);
        return;
      }
      if (
        state.preview.sourceProfileId !== state.sourceProfileId ||
        state.preview.recipientUsername !== byId("share-recipient-username").value ||
        state.preview.selection !== JSON.stringify(selection) ||
        state.preview.expiresAt !== byId("share-expires-at").value
      ) {
        clearPreview();
        setStatus(createStatus, "The form changed. Preview the selection again before inviting.", true);
        return;
      }
      const epoch = state.epoch;
      createButton.disabled = true;
      previewButton.disabled = true;
      setStatus(createStatus, "Creating the encrypted invitation…");
      try {
        await api.post(
          `/profiles/${encodeURIComponent(state.sourceProfileId)}/shares`,
          {
            recipient_username: byId("share-recipient-username").value,
            selection,
            expires_at: expiry,
          },
        );
        if (!current(epoch)) return;
        if (createDialog.open) createDialog.close();
        setStatus(sharingStatus, "Invitation created. The recipient must accept before reading the snapshot.");
        await refreshCollections();
      } catch (error) {
        if (!current(epoch)) return;
        setStatus(
          createStatus,
          error?.status === 404
            ? "The recipient could not be used for sharing."
            : error?.message || "The invitation could not be created.",
          true,
        );
        await handleRequestError(error, epoch);
      } finally {
        if (current(epoch) && createDialog.open) {
          createButton.disabled = false;
          previewButton.disabled = false;
        }
      }
    }

    async function handleRequestError(error, epoch) {
      if (!current(epoch)) return;
      if (error?.status === 401 && callbacks?.onUnauthorized) {
        const signedOut = await callbacks.onUnauthorized(error);
        if (signedOut || !current(epoch)) return;
      }
      if (error?.status === 423) {
        clearSensitiveState();
        if (callbacks?.onLocked) await callbacks.onLocked();
      }
    }

    function shareCard(item, direction) {
      const card = textElement("article", "sharing-card");
      const header = textElement("div", "sharing-card-heading");
      const title = direction === "incoming"
        ? `From ${item.owner_username}`
        : `To ${item.recipient_username}`;
      header.append(textElement("h5", "", title));
      header.append(textElement("span", `sharing-state sharing-state-${item.state}`, item.state));
      card.append(header);
      const profileLabel = direction === "outgoing"
        ? `Profile ${String(item.profile_id).slice(0, 8)}`
        : `Snapshot ${String(item.snapshot_published_at || "").slice(0, 10)}`;
      card.append(textElement("p", "sharing-card-meta", profileLabel));
      if (item.expires_at) {
        card.append(textElement("p", "sharing-card-meta", `Expires ${item.expires_at}`));
      }
      const actions = textElement("div", "sharing-card-actions");
      if (direction === "outgoing" && ["pending", "accepted"].includes(item.state)) {
        const refresh = textElement("button", "button button-secondary", "Publish refreshed snapshot");
        refresh.type = "button";
        refresh.addEventListener("click", () => void refreshShare(item));
        const revoke = textElement("button", "button button-danger", "Revoke");
        revoke.type = "button";
        revoke.addEventListener("click", () => void revokeShare(item));
        actions.append(refresh, revoke);
      }
      if (direction === "incoming" && item.state === "pending") {
        const accept = textElement("button", "button button-primary", "Accept");
        accept.type = "button";
        accept.addEventListener("click", () => void decideInvitation(item, "accept"));
        const decline = textElement("button", "button button-secondary", "Decline");
        decline.type = "button";
        decline.addEventListener("click", () => void decideInvitation(item, "decline"));
        actions.append(accept, decline);
      }
      if (direction === "incoming" && item.state === "accepted") {
        const view = textElement("button", "button button-primary", "View snapshot");
        view.type = "button";
        view.addEventListener("click", () => void viewSnapshot(item));
        const remove = textElement("button", "button button-secondary", "Remove");
        remove.type = "button";
        remove.addEventListener("click", () => void removeReceived(item));
        actions.append(view, remove);
      }
      if (actions.childElementCount) card.append(actions);
      return card;
    }

    function renderList(container, items, direction) {
      container.replaceChildren();
      if (!Array.isArray(items) || items.length === 0) {
        container.append(textElement("p", "small-status", `No ${direction} shares.`));
        return;
      }
      for (const item of items) container.append(shareCard(item, direction));
    }

    async function refreshCollections() {
      if (!state.active) return;
      if (state.listController) state.listController.abort();
      const controller = new AbortController();
      state.listController = controller;
      const epoch = state.epoch;
      try {
        const [outgoing, incoming] = await Promise.all([
          api.get("/shares/outgoing?page=1&page_size=50", { signal: controller.signal }),
          api.get("/shares/incoming?page=1&page_size=50", { signal: controller.signal }),
        ]);
        if (!current(epoch)) return;
        state.outgoing = Array.isArray(outgoing?.items) ? outgoing.items : [];
        state.incoming = Array.isArray(incoming?.items) ? incoming.items : [];
        renderList(outgoingList, state.outgoing, "outgoing");
        renderList(incomingList, state.incoming, "incoming");
        if (state.snapshotShareId) {
          const stillAccepted = state.incoming.some(
            (item) => item.share_id === state.snapshotShareId && item.state === "accepted",
          );
          if (!stillAccepted) clearSnapshot();
        }
        setStatus(sharingStatus, "");
      } catch (error) {
        if (!current(epoch) || error?.name === "AbortError") return;
        setStatus(sharingStatus, error?.message || "Sharing collections could not be loaded.", true);
        await handleRequestError(error, epoch);
      } finally {
        if (state.listController === controller) state.listController = null;
      }
    }

    async function decideInvitation(item, action) {
      const epoch = state.epoch;
      try {
        await api.post(`/shares/${encodeURIComponent(item.share_id)}/${action}`, {});
        if (!current(epoch)) return;
        setStatus(sharingStatus, action === "accept" ? "Invitation accepted." : "Invitation declined.");
        await refreshCollections();
      } catch (error) {
        if (!current(epoch)) return;
        setStatus(sharingStatus, error?.message || "The invitation could not be updated.", true);
        await handleRequestError(error, epoch);
      }
    }

    async function revokeShare(item) {
      if (!root.confirm(`Revoke this read-only share with ${item.recipient_username}?`)) return;
      const epoch = state.epoch;
      try {
        await api.post(`/shares/${encodeURIComponent(item.share_id)}/revoke`, {});
        if (!current(epoch)) return;
        setStatus(sharingStatus, "Sharing access revoked.");
        await refreshCollections();
      } catch (error) {
        if (!current(epoch)) return;
        setStatus(sharingStatus, error?.message || "The share could not be revoked.", true);
        await handleRequestError(error, epoch);
      }
    }

    async function refreshShare(item) {
      const epoch = state.epoch;
      try {
        await api.post(`/shares/${encodeURIComponent(item.share_id)}/refresh`, {
          expected_snapshot_revision: item.snapshot_revision,
        });
        if (!current(epoch)) return;
        setStatus(sharingStatus, "A refreshed snapshot was published using the original field selection.");
        await refreshCollections();
      } catch (error) {
        if (!current(epoch)) return;
        setStatus(sharingStatus, error?.message || "The snapshot could not be refreshed.", true);
        await handleRequestError(error, epoch);
        await refreshCollections();
      }
    }

    async function removeReceived(item) {
      const epoch = state.epoch;
      try {
        await api.post(`/shares/${encodeURIComponent(item.share_id)}/remove`, {});
        if (!current(epoch)) return;
        if (state.snapshotShareId === item.share_id) clearSnapshot();
        setStatus(sharingStatus, "Received snapshot removed from this account.");
        await refreshCollections();
      } catch (error) {
        if (!current(epoch)) return;
        setStatus(sharingStatus, error?.message || "The received share could not be removed.", true);
        await handleRequestError(error, epoch);
      }
    }

    function clearSnapshot() {
      if (state.snapshotController) state.snapshotController.abort();
      state.snapshotController = null;
      state.snapshot = null;
      state.snapshotShareId = null;
      snapshotContent.replaceChildren();
      byId("shared-snapshot-owner").textContent = "";
      if (snapshotDialog.open) snapshotDialog.close();
    }

    function renderSnapshot(snapshot) {
      snapshotContent.replaceChildren();
      const fields = snapshot?.fields;
      if (!fields || typeof fields !== "object") return;
      for (const [key, value] of Object.entries(fields)) {
        if (!Object.prototype.hasOwnProperty.call(FIELD_LABELS, key)) continue;
        const section = textElement("section", "share-preview-section");
        section.append(textElement("h4", "", FIELD_LABELS[key]));
        if (key === "photo") {
          section.append(textElement("p", "", "A photograph is included in this snapshot."));
        } else {
          const pre = textElement("pre", "share-preview-value");
          pre.textContent = JSON.stringify(value, null, 2);
          section.append(pre);
        }
        snapshotContent.append(section);
      }
    }

    async function viewSnapshot(item) {
      if (state.snapshotController) state.snapshotController.abort();
      const controller = new AbortController();
      state.snapshotController = controller;
      const epoch = state.epoch;
      try {
        const result = await api.get(
          `/shares/${encodeURIComponent(item.share_id)}/snapshot`,
          { signal: controller.signal },
        );
        if (!current(epoch)) return;
        state.snapshot = result.snapshot;
        state.snapshotShareId = item.share_id;
        byId("shared-snapshot-owner").textContent = `Shared by ${item.owner_username}`;
        renderSnapshot(result.snapshot);
        snapshotDialog.showModal();
        byId("close-shared-snapshot").focus();
      } catch (error) {
        if (!current(epoch) || error?.name === "AbortError") return;
        setStatus(
          sharingStatus,
          error?.status === 404
            ? "This snapshot is no longer available."
            : error?.message || "The shared snapshot could not be opened.",
          true,
        );
        await handleRequestError(error, epoch);
        await refreshCollections();
      } finally {
        if (state.snapshotController === controller) state.snapshotController = null;
      }
    }

    function activate() {
      if (state.active) return;
      state.active = true;
      void refreshCollections();
    }

    previewButton.addEventListener("click", () => void requestPreview());
    createButton.addEventListener("click", () => void createShare());
    createForm.addEventListener("input", (event) => {
      if (event.target === previewButton || event.target === createButton) return;
      clearPreview();
      setStatus(createStatus, "");
    });
    byId("cancel-share-create").addEventListener("click", () => createDialog.close());
    createDialog.addEventListener("close", resetCreateDialog);
    byId("close-shared-snapshot").addEventListener("click", clearSnapshot);
    snapshotDialog.addEventListener("close", () => {
      state.snapshot = null;
      state.snapshotShareId = null;
      snapshotContent.replaceChildren();
      byId("shared-snapshot-owner").textContent = "";
    });

    return Object.freeze({
      activate,
      clear: clearSensitiveState,
      open,
      refresh: refreshCollections,
    });
  }

  root.PersonaSharing = Object.freeze({ create });
})(globalThis);
