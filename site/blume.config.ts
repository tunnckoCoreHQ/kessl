import { defineConfig } from "blume";
import { cloudflare } from "blume/deploy";

export default defineConfig({
  title: "kessl",
  description: "A post-quantum vault for passkeys and secrets that you host yourself.",
  basePath: "/docs",
  content: {
    root: "../docs",
    // A skill has frontmatter that is not page frontmatter. The site publishes the skills through `agents.skills`.
    exclude: ["skills/**"],
  },
  github: {
    owner: "tunnckoCoreHQ",
    repo: "kessl",
    branch: "master",
    dir: "site",
  },
  navigation: {
    actions: [{ href: "/", label: "Docs" }],
    sidebar: {
      display: "group",
      items: [
        "/",
        {
          label: "Guide",
          icon: "book-marked",
          collapsed: false,
          items: [
            "/guide/install",
            "/guide/server-linux",
            "/guide/server-workers",
            "/guide/entries",
            "/guide/lock",
            "/guide/pairing",
            "/guide/service-keys",
            "/guide/bridge",
            "/guide/vaults",
            "/guide/new-key",
            "/guide/systemd",
            "/guide/nixos",
          ],
        },
        {
          label: "Reference",
          icon: "library",
          collapsed: false,
          items: [
            "/reference/commands",
            "/reference/exit-codes",
            "/reference/settings",
            "/reference/kinds",
            "/reference/api",
            "/reference/security",
            "/reference/glossary",
          ],
        },
      ],
    },
  },
  footer: {
    links: [{ label: "kessl-cli", href: "https://crates.io/crates/kessl-cli" }],
  },
  agents: {
    skills: "../docs/skills",
  },
  deployment: cloudflare({
    output: "static",
    site: "https://kessl.wgw.lol",
  }),
});
