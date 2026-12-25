(function exposePersonaConfig(root) {
  "use strict";

  const config = Object.freeze({
    apiBase: "/api",
  });

  root.PERSONA_CONFIG = config;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = config;
  }
})(globalThis);
