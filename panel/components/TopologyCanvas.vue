<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Diagrama del plano de datos: clientes → nginx → hosts → destinos. Canvas con paneo, zoom,
// resaltado de la ruta al pasar el ratón y navegación al host al pulsarlo.
import type { DiagramHost, NginxStatus, UpstreamTarget } from "~/types/hosts";
import type { NetworkInterface } from "~/types/network";

type Target = UpstreamTarget;

const props = defineProps<{
  hosts: DiagramHost[];
  nginx: NginxStatus | null;
  hostsPort: number;
  httpsPort: number;
  networks?: NetworkInterface[];
  hasTailscale?: boolean;
  tailscale?: string[];
}>();

const emit = defineEmits<{ open: [id: string] }>();

const { t, locale } = useI18n();

type Kind = "ingress" | "tailscale" | "nginx" | "host" | "target";
type Node = {
  kind: Kind;
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  sub: string;
  badges: string;
  tone: "accent" | "warning" | "danger" | "muted";
  hostId?: string;
  key: string;
};
type Edge = { from: string; to: string; dashed: boolean; tone: "accent" | "muted" | "warning" | "danger" };

const canvas = ref<HTMLCanvasElement | null>(null);
const wrap = ref<HTMLDivElement | null>(null);
const hoverKey = ref<string | null>(null);
const pointer = { x: 0, y: 0 };
const zoomLabel = ref("100%");

const PAD = 24;
const GAP_X = 62;
const W_INGRESS = 152;
const W_TS = 132;
const W_NGINX = 138;
const W_HOST = 188;
const W_TARGET = 178;
const H_INGRESS = 104;
const H_HOST = 68;
const H_TARGET = 42;

let worldW = W_INGRESS + GAP_X + W_NGINX + GAP_X + W_HOST + GAP_X + W_TARGET;

let nodes: Node[] = [];
let edges: Edge[] = [];
let worldH = 240;

// Vista: `scale` combina el ajuste inicial con el zoom del usuario.
const view = { scale: 1, zoom: 1, tx: 0, ty: 0, fit: 1 };
let W = 0;
let H = 0;
let dpr = 1;

function targetsOf(host: DiagramHost): Target[] {
  if (host.upstreams.length) return host.upstreams;
  return host.upstream ? [{ url: host.upstream, weight: 1, backup: false }] : [];
}

function balanceLabel(balance: string): string {
  if (balance === "least_conn") return t("diagram.balanceLeast");
  if (balance === "ip_hash") return t("diagram.balanceIpHash");
  return t("diagram.balanceRoundRobin");
}

/** Los destinos se etiquetan sin esquema: `127.0.0.1:3000`; la URL completa va en el globo. */
function shortUrl(url: string): string {
  return url.replace(/^https?:\/\//, "").replace(/\/$/, "");
}

function badgesOf(host: DiagramHost): string {
  const tags: string[] = [];
  // La estrategia primero: si hay que recortar, se pierde lo menos útil.
  if (targetsOf(host).length > 1) tags.push(balanceLabel(host.balance));
  if (host.tls) tags.push("TLS");
  if (host.acme) tags.push("ACME");
  if (host.grpc) tags.push("gRPC");
  tags.push(host.inspect ? t("diagram.badgeInspect") : t("diagram.badgeDirect"));
  if (!host.enabled) tags.push(t("diagram.badgeOff"));
  return tags.join(" · ");
}

function layout() {
  nodes = [];
  edges = [];
  const hosts = props.hosts;

  // Bandas verticales: una por host, con sus destinos apilados a la derecha.
  const bands: { id: string; top: number; height: number; targets: Target[] }[] = [];
  let y = PAD;
  for (const host of hosts) {
    const targets = targetsOf(host);
    const targetsH = targets.length ? targets.length * H_TARGET + (targets.length - 1) * 8 : H_TARGET;
    const height = Math.max(H_HOST, targetsH) + 18;
    bands.push({ id: host.id, top: y, height, targets });
    y += height;
  }
  worldH = Math.max(y + PAD, 200);

  const ingressX = PAD;
  const tsX = ingressX + W_INGRESS + GAP_X;
  const nginxX = props.hasTailscale ? tsX + W_TS + GAP_X : ingressX + W_INGRESS + GAP_X;
  const hostX = nginxX + W_NGINX + GAP_X;
  const targetX = hostX + W_HOST + GAP_X;
  worldW = targetX + W_TARGET + PAD;

  nodes.push({
    kind: "ingress",
    key: "ingress",
    x: ingressX,
    y: worldH / 2 - H_INGRESS / 2,
    w: W_INGRESS,
    h: H_INGRESS,
    title: t("diagram.internetShort"),
    sub: `:${props.hostsPort} · :${props.httpsPort}`,
    badges: "",
    tone: "accent",
  });
  if (props.hasTailscale) {
    nodes.push({
      kind: "tailscale",
      key: "tailscale",
      x: tsX,
      y: worldH / 2 - 40,
      w: W_TS,
      h: 80,
      title: t("diagram.tailscale"),
      sub: (props.tailscale ?? []).slice(0, 2).join(", ") || t("diagram.noData"),
      badges: t("diagram.tailscaleBadge"),
      tone: "accent",
    });
  }

  const enabledNets = (props.networks ?? []).filter(
    (n) => !n.disabled && n.addresses.some((a) => a.scope !== "loopback"),
  );
  const netLabel = enabledNets.length
    ? ` · ${enabledNets.length} ${t("diagram.networks")}`
    : "";

  nodes.push({
    kind: "nginx",
    key: "nginx",
    x: nginxX,
    y: worldH / 2 - 40,
    w: W_NGINX,
    h: 80,
    title: "nginx",
    sub: (props.nginx?.version ?? t("diagram.noData")).replace("nginx version: ", ""),
    badges: props.nginx?.running ? `${props.nginx.server_blocks} server{}${netLabel}` : t("diagram.stopped"),
    tone: props.nginx?.running ? "accent" : "danger",
  });
  if (props.hasTailscale) {
    edges.push({ from: "ingress", to: "tailscale", dashed: false, tone: "accent" });
    edges.push({
      from: "tailscale",
      to: "nginx",
      dashed: false,
      tone: props.nginx?.running ? "accent" : "danger",
    });
  } else {
    edges.push({
      from: "ingress",
      to: "nginx",
      dashed: false,
      tone: props.nginx?.running ? "accent" : "danger",
    });
  }

  for (const [i, host] of hosts.entries()) {
    const band = bands[i]!;
    const cy = band.top + band.height / 2;
    const key = `host:${host.id}`;
    nodes.push({
      kind: "host",
      key,
      hostId: host.id,
      x: hostX,
      y: cy - H_HOST / 2,
      w: W_HOST,
      h: H_HOST,
      title: host.hostname,
      sub: host.aliases.length ? host.aliases.join(", ") : host.id,
      badges: badgesOf(host),
      tone: host.enabled ? "accent" : "danger",
    });
    edges.push({
      from: "nginx",
      to: key,
      dashed: !host.enabled,
      tone: host.enabled ? "accent" : "muted",
    });

    const targets = band.targets;
    const blockH = targets.length * H_TARGET + Math.max(0, targets.length - 1) * 8;
    let ty = cy - blockH / 2;
    for (const [j, target] of targets.entries()) {
      const tkey = `target:${host.id}:${j}`;
      nodes.push({
        kind: "target",
        key: tkey,
        x: targetX,
        y: ty,
        w: W_TARGET,
        h: H_TARGET,
        title: shortUrl(target.url),
        sub: [targets.length > 1 ? t("diagram.weight", { weight: target.weight }) : t("diagram.onlyTarget"), target.backup ? t("diagram.backup") : ""]
          .filter(Boolean)
          .join(" · "),
        badges: "",
        tone: target.backup ? "warning" : "muted",
      });
      edges.push({
        from: key,
        to: tkey,
        dashed: target.backup,
        tone: target.backup ? "warning" : host.enabled ? "accent" : "muted",
      });
      ty += H_TARGET + 8;
    }
  }
}

function palette() {
  const style = getComputedStyle(document.documentElement);
  const read = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback;
  return {
    surface: read("--s-bg-surface", "#12121f"),
    alt: read("--s-bg-surface-alt", "#171728"),
    border: read("--s-border", "#2a2a44"),
    text: read("--s-text", "#e6e6f0"),
    muted: read("--s-text-secondary", "#8888aa"),
    accent: read("--s-accent", "#00d4ff"),
    warning: read("--s-warning", "#f5a623"),
    danger: read("--s-danger", "#ff4b3e"),
    ok: read("--s-success", "#52d273"),
  };
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function clipText(ctx: CanvasRenderingContext2D, text: string, max: number) {
  if (ctx.measureText(text).width <= max) return text;
  let out = text;
  while (out.length > 1 && ctx.measureText(`${out}…`).width > max) out = out.slice(0, -1);
  return `${out}…`;
}

function draw(t: number) {
  const el = canvas.value;
  const ctx = el?.getContext("2d");
  if (!el || !ctx) return;
  const c = palette();
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);

  // Rejilla tenue para dar profundidad al lienzo.
  ctx.save();
  ctx.strokeStyle = c.border;
  ctx.globalAlpha = 0.35;
  ctx.lineWidth = 1;
  const step = 28 * view.scale;
  if (step > 8) {
    for (let x = view.tx % step; x < W; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, H);
      ctx.stroke();
    }
    for (let y = view.ty % step; y < H; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(W, y);
      ctx.stroke();
    }
  }
  ctx.restore();

  ctx.save();
  ctx.translate(view.tx, view.ty);
  ctx.scale(view.scale, view.scale);

  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const hovered = hoverKey.value;
  const linked = new Set<string>();
  if (hovered) {
    for (const edge of edges) {
      if (edge.from === hovered) linked.add(edge.to);
      if (edge.to === hovered) linked.add(edge.from);
    }
    linked.add(hovered);
  }

  // Aristas.
  for (const edge of edges) {
    const a = byKey.get(edge.from);
    const b = byKey.get(edge.to);
    if (!a || !b) continue;
    const active = !hovered || linked.has(edge.from) && linked.has(edge.to);
    const tone = edge.tone === "accent" ? c.accent : edge.tone === "warning" ? c.warning : edge.tone === "danger" ? c.danger : c.muted;
    ctx.save();
    ctx.globalAlpha = active ? (hovered ? 1 : 0.75) : 0.18;
    ctx.strokeStyle = tone;
    ctx.lineWidth = hovered && active ? 2.2 : 1.6;
    ctx.setLineDash(edge.dashed ? [6, 6] : []);
    const x1 = a.x + a.w;
    const y1 = a.y + a.h / 2;
    const x2 = b.x;
    const y2 = b.y + b.h / 2;
    const mid = (x1 + x2) / 2;
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.bezierCurveTo(mid, y1, mid, y2, x2, y2);
    ctx.stroke();
    // Pulso de tráfico recorriendo la arista.
    if (edge.tone !== "muted") {
      const phase = ((t / 1400) + (edge.to.length % 7) * 0.13) % 1;
      const px = bezier(x1, mid, mid, x2, phase);
      const py = bezier(y1, y1, y2, y2, phase);
      ctx.setLineDash([]);
      ctx.globalAlpha = active ? 0.9 : 0.15;
      ctx.fillStyle = tone;
      ctx.beginPath();
      ctx.arc(px, py, 2.4, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }

  // Nodos.
  for (const node of nodes) {
    const isHover = node.key === hovered;
    if (node.kind === "ingress") {
      ctx.save();
      ctx.globalAlpha = hovered !== null && !linked.has(node.key) ? 0.35 : 1;
      drawInternetBox(ctx, node, t, isHover, c);
      ctx.restore();
      continue;
    }
    const dim = hovered !== null && !linked.has(node.key);
    const stroke = node.kind === "nginx"
      ? (props.nginx?.running ? c.ok : c.danger)
      : node.kind === "tailscale"
        ? c.accent
        : isHover
          ? c.accent
          : c.border;
    ctx.save();
    ctx.globalAlpha = dim ? 0.35 : 1;
    roundRect(ctx, node.x, node.y, node.w, node.h, 8);
    ctx.fillStyle = c.surface;
    ctx.fill();
    ctx.lineWidth = isHover ? 2 : 1.2;
    ctx.strokeStyle = stroke;
    ctx.stroke();

    ctx.fillStyle = c.text;
    ctx.font = "600 14px system-ui, sans-serif";
    ctx.textBaseline = "alphabetic";
    ctx.fillText(clipText(ctx, node.title, node.w - 24), node.x + 12, node.y + 24);

    ctx.font = "11.5px ui-monospace, monospace";
    ctx.fillStyle = c.muted;
    ctx.fillText(clipText(ctx, node.sub, node.w - 24), node.x + 12, node.y + 41);

    if (node.badges) {
      ctx.font = "10.5px system-ui, sans-serif";
      ctx.fillStyle = node.tone === "danger" ? c.danger : node.tone === "warning" ? c.warning : c.accent;
      ctx.fillText(clipText(ctx, node.badges, node.w - 24), node.x + 12, node.y + node.h - 10);
    }

    if (node.kind === "nginx" && props.nginx?.running) {
      const r = 3 + 1.6 * Math.sin(t / 300);
      ctx.beginPath();
      ctx.fillStyle = c.ok;
      ctx.arc(node.x + node.w - 14, node.y + 14, r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }
  ctx.restore();

  // Globo de detalles en coordenadas de pantalla: el texto no se escala con el zoom.
  const hoveredNode = hoverKey.value ? byKey.get(hoverKey.value) : undefined;
  if (hoveredNode) {
    const lines = tooltipLines(hoveredNode);
    ctx.save();
    ctx.font = "11.5px system-ui, sans-serif";
    const width = Math.max(...lines.map((line) => ctx.measureText(line).width)) + 18;
    const height = lines.length * 16 + 12;
    // Pegado al nodo (no al cursor): estable y sin tapar lo que se está mirando.
    const nodeX = hoveredNode.x * view.scale + view.tx;
    const nodeY = hoveredNode.y * view.scale + view.ty;
    const nodeW = hoveredNode.w * view.scale;
    const nodeH = hoveredNode.h * view.scale;
    // A la izquierda del nodo: a la derecha están sus destinos y las aristas. Si no cabe
    // (nodo más a la izquierda), debajo, y solo entonces a la derecha.
    let x = nodeX - width - 10;
    let y = nodeY;
    if (x < 6) {
      const below = nodeY + nodeH + 10;
      if (below + height <= H - 6) {
        x = nodeX + nodeW / 2 - width / 2;
        y = below;
      } else {
        x = nodeX + nodeW + 10;
      }
    }
    if (x < 6) x = 6;
    if (y + height > H - 6) y = H - height - 6;
    if (y < 6) y = 6;
    roundRect(ctx, x, y, width, height, 6);
    ctx.fillStyle = c.alt;
    ctx.fill();
    ctx.strokeStyle = c.border;
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.fillStyle = c.text;
    lines.forEach((line, i) => {
      ctx.fillStyle = i === 0 ? c.text : c.muted;
      ctx.fillText(line, x + 9, y + 20 + i * 16);
    });
    ctx.restore();
  }
}

/** La caja negra de "The IT Crowd": perspectiva isométrica, rótulo y un led rojo que parpadea. */
function drawInternetBox(
  ctx: CanvasRenderingContext2D,
  node: Node,
  t: number,
  hovered: boolean,
  c: ReturnType<typeof palette>,
) {
  const cx = node.x + node.w / 2;
  const by = node.y + 50;

  // Cara frontal: 108 × 26; el fondo se desplaza con el vector de profundidad.
  const half = 54;
  const frontH = 26;
  const depth = { x: 17, y: -14 };
  const a = { x: cx - half, y: by + frontH };            // abajo-izquierda
  const b = { x: cx + half - depth.x * 0.9, y: by + frontH }; // abajo-derecha
  const d = { x: a.x, y: by };                            // arriba-izquierda
  const e = { x: b.x, y: by };                            // arriba-derecha
  const d2 = { x: d.x + depth.x, y: d.y + depth.y };
  const e2 = { x: e.x + depth.x, y: e.y + depth.y };

  const face = (pts: { x: number; y: number }[], fill: string) => {
    ctx.beginPath();
    ctx.moveTo(pts[0]!.x, pts[0]!.y);
    for (const p of pts.slice(1)) ctx.lineTo(p.x, p.y);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
    ctx.strokeStyle = hovered ? c.accent : "rgba(255,255,255,0.16)";
    ctx.lineWidth = hovered ? 1.4 : 1;
    ctx.stroke();
  };

  // Orden: caras laterales primero y la superior al final (luz desde arriba).
  face([a, b, e, d], "#2a2a31");
  face([b, e, e2, { x: b.x + depth.x, y: b.y + depth.y }], "#1d1d24");
  face([d, e, e2, d2], hovered ? "#5a5a68" : "#4a4a55");

  // Led en la cara superior: encendido 0,9 s de cada 1,6 s.
  const led = { x: cx + 9, y: by - 5 };
  const on = t % 1600 < 900;
  if (on) {
    const glow = ctx.createRadialGradient(led.x, led.y, 0, led.x, led.y, 12);
    glow.addColorStop(0, "rgba(255,60,50,0.55)");
    glow.addColorStop(1, "rgba(255,60,50,0)");
    ctx.fillStyle = glow;
    ctx.beginPath();
    ctx.arc(led.x, led.y, 12, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.beginPath();
  ctx.fillStyle = on ? "#ff3b30" : "#6b1712";
  ctx.arc(led.x, led.y, 3.1, 0, Math.PI * 2);
  ctx.fill();
  if (on) {
    ctx.beginPath();
    ctx.fillStyle = "rgba(255,255,255,0.85)";
    ctx.arc(led.x - 0.9, led.y - 1, 1.05, 0, Math.PI * 2);
    ctx.fill();
  }

  ctx.textAlign = "center";
  ctx.font = "600 10px ui-monospace, monospace";
  ctx.fillStyle = "#3fbf5f";
  ctx.fillText("The internet", cx, node.y + 14);

  ctx.font = "10.5px ui-monospace, monospace";
  ctx.fillStyle = c.muted;
  ctx.fillText(node.sub, cx, node.y + node.h - 5);
  ctx.textAlign = "left";
}

function tooltipLines(node: Node): string[] {
  if (node.kind === "host") {
    const host = props.hosts.find((h) => h.id === node.hostId);
    if (!host) return [node.title];
    const targets = targetsOf(host);
    return [
      host.hostname,
      host.aliases.length ? t("diagram.alias", { list: host.aliases.join(", ") }) : t("diagram.noAlias"),
      t("diagram.idState", { id: host.id, state: host.enabled ? t("diagram.active") : t("diagram.off") }),
      t("diagram.balanceLabel", { strategy: targets.length > 1 ? balanceLabel(host.balance) : t("diagram.singleTarget") }),
      t("diagram.inspectLabel", { mode: host.inspect ? t("diagram.core") : t("diagram.nginxDirect") }) + (host.grpc ? " · gRPC" : ""),
      t("diagram.tlsLabel", { tls: host.tls ? t("common.yes") : t("common.no"), acme: host.acme ? t("common.yes") : t("common.no") }),
    ];
  }
  if (node.kind === "target") {
    const [, hostId, index] = node.key.split(":");
    const host = props.hosts.find((h) => h.id === hostId);
    const target = host ? targetsOf(host)[Number(index)] : undefined;
    if (!target) return [node.title];
    return [
      target.url,
      `${t("diagram.weight", { weight: target.weight })} · ${target.backup ? t("diagram.backup") : t("diagram.principal")}`,
      t("diagram.via", { via: host?.inspect ? t("diagram.core") : "nginx" }),
    ];
  }
  if (node.kind === "nginx") {
    const nets = (props.networks ?? []).filter(
      (n) => !n.disabled && n.addresses.some((a) => a.scope !== "loopback"),
    );
    return [
      "nginx",
      (props.nginx?.version ?? t("diagram.noData")).replace("nginx version: ", ""),
      `${props.nginx?.server_blocks ?? 0} server{} · ${t("diagram.generation", { generation: props.nginx?.generation ?? 0 })}`,
      `${t("diagram.networks")}: ${nets.map((n) => n.name).join(", ") || t("diagram.noNetworks")}`,
      props.nginx?.running ? t("diagram.running") : t("diagram.stopped"),
    ];
  }
  if (node.kind === "tailscale") {
    return [
      t("diagram.tailscale"),
      (props.tailscale ?? []).join(", ") || t("diagram.noData"),
      t("diagram.tailscaleBadge"),
    ];
  }
  return [
    t("diagram.internet"),
    t("diagram.httpLine", { http: props.hostsPort, https: props.httpsPort }),
    t("diagram.hostsBehind", props.hosts.length),
  ];
}

function bezier(p0: number, p1: number, p2: number, p3: number, t: number) {
  const mt = 1 - t;
  return mt * mt * mt * p0 + 3 * mt * mt * t * p1 + 3 * mt * t * t * p2 + t * t * t * p3;
}

function toWorld(mx: number, my: number) {
  return { x: (mx - view.tx) / view.scale, y: (my - view.ty) / view.scale };
}

function nodeAt(mx: number, my: number): Node | null {
  const p = toWorld(mx, my);
  for (let i = nodes.length - 1; i >= 0; i -= 1) {
    const n = nodes[i]!;
    if (p.x >= n.x && p.x <= n.x + n.w && p.y >= n.y && p.y <= n.y + n.h) return n;
  }
  return null;
}

function fit() {
  const el = canvas.value;
  if (!el) return;
  W = el.clientWidth;
  H = el.clientHeight;
  const scale = Math.min((W - PAD * 2) / worldW, (H - PAD * 2) / worldH, 1.15);
  view.scale = scale;
  view.zoom = 1;
  view.fit = scale;
  view.tx = (W - worldW * scale) / 2;
  view.ty = (H - worldH * scale) / 2;
  zoomLabel.value = `${Math.round(scale * 100)}%`;
}

function zoomBy(factor: number, cx?: number, cy?: number) {
  const el = canvas.value;
  if (!el) return;
  const px = cx ?? W / 2;
  const py = cy ?? H / 2;
  const next = Math.min(Math.max(view.scale * factor, view.fit * 0.6), view.fit * 3.2);
  const ratio = next / view.scale;
  view.tx = px - (px - view.tx) * ratio;
  view.ty = py - (py - view.ty) * ratio;
  view.scale = next;
  view.zoom = next / view.fit;
  zoomLabel.value = `${Math.round(next * 100)}%`;
}

let dragging = false;
let moved = false;
let last = { x: 0, y: 0 };

function onPointerDown(e: PointerEvent) {
  dragging = true;
  moved = false;
  last = { x: e.offsetX, y: e.offsetY };
  (e.target as HTMLElement).setPointerCapture?.(e.pointerId);
}

function onPointerMove(e: PointerEvent) {
  pointer.x = e.offsetX;
  pointer.y = e.offsetY;
  if (dragging) {
    const dx = e.offsetX - last.x;
    const dy = e.offsetY - last.y;
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    view.tx += dx;
    view.ty += dy;
    last = { x: e.offsetX, y: e.offsetY };
    return;
  }
  const node = nodeAt(e.offsetX, e.offsetY);
  hoverKey.value = node?.key ?? null;
  if (canvas.value) {
    canvas.value.style.cursor = node?.kind === "host" ? "pointer" : "grab";
  }
}

function onPointerUp(e: PointerEvent) {
  const wasDragging = dragging;
  dragging = false;
  if (!wasDragging || moved) return;
  const node = nodeAt(e.offsetX, e.offsetY);
  if (node?.kind === "host" && node.hostId) emit("open", node.hostId);
}

function onWheel(e: WheelEvent) {
  e.preventDefault();
  const rect = canvas.value?.getBoundingClientRect();
  const cx = rect ? e.clientX - rect.left : undefined;
  const cy = rect ? e.clientY - rect.top : undefined;
  zoomBy(e.deltaY < 0 ? 1.12 : 1 / 1.12, cx, cy);
}

let raf = 0;
function loop(time: number) {
  draw(time);
  raf = requestAnimationFrame(loop);
}

let observer: ResizeObserver | null = null;

onMounted(() => {
  const el = canvas.value;
  if (!el) return;
  dpr = Math.min(window.devicePixelRatio || 1, 2);
  const resize = () => {
    W = el.clientWidth;
    H = el.clientHeight;
    el.width = Math.round(W * dpr);
    el.height = Math.round(H * dpr);
    layout();
    fit();
  };
  observer = new ResizeObserver(resize);
  observer.observe(el);
  resize();
  raf = requestAnimationFrame(loop);
});

onBeforeUnmount(() => {
  cancelAnimationFrame(raf);
  observer?.disconnect();
});

// La firma evita recolocar (y perder el zoom) cuando el sondeo devuelve lo mismo.
function signature() {
  const hosts = props.hosts
    .map((h) =>
      [
        h.id,
        h.hostname,
        h.aliases.join(","),
        h.balance,
        h.inspect ? 1 : 0,
        h.grpc ? 1 : 0,
        h.tls ? 1 : 0,
        h.acme ? 1 : 0,
        h.enabled ? 1 : 0,
        targetsOf(h).map((t) => `${t.url}:${t.weight}:${t.backup ? 1 : 0}`).join("+"),
      ].join("~"),
    )
    .join("|");
  const nets = (props.networks ?? [])
    .map((n) => `${n.name}:${n.disabled ? 0 : 1}:${n.addresses.map((a) => a.address).join("+")}`)
    .join("|");
  return `${hosts}#${props.nginx?.running}#${props.nginx?.server_blocks}#${props.hostsPort}#${props.httpsPort}#${locale.value}#${props.hasTailscale}#${(props.tailscale ?? []).join(",")}#${nets}`;
}

let lastSignature = "";

watch(
  () => signature(),
  (value) => {
    if (value === lastSignature) return;
    lastSignature = value;
    layout();
    fit();
  },
);
</script>

<template>
  <section class="panel diagram">
    <header class="bar">
      <h2>{{ $t("diagram.title") }}</h2>
      <div class="tools">
        <span class="muted small">{{ $t("diagram.hostCount", hosts.length) }}</span>
        <button type="button" class="ctl" :title="$t('diagram.zoomOut')" @click="zoomBy(1 / 1.15)">−</button>
        <span class="muted small zoom">{{ zoomLabel }}</span>
        <button type="button" class="ctl" :title="$t('diagram.zoomIn')" @click="zoomBy(1.15)">+</button>
        <button type="button" class="ctl wide" :title="$t('diagram.fit')" @click="fit">{{ $t("diagram.fit") }}</button>
      </div>
    </header>
    <div ref="wrap" class="canvas-wrap">
      <canvas
        ref="canvas"
        role="img"
        :aria-label="$t('diagram.aria', { count: hosts.length })"
        @pointerdown="onPointerDown"
        @pointermove="onPointerMove"
        @pointerup="onPointerUp"
        @pointerleave="hoverKey = null"
        @wheel="onWheel"
      />
      <p v-if="!hosts.length" class="empty muted small">
        {{ $t("diagram.emptyBefore") }} <NuxtLink to="/hosts">{{ $t("diagram.emptyLink") }}</NuxtLink> {{ $t("diagram.emptyAfter") }}
      </p>
    </div>
    <p class="legend muted small">
      {{ $t("diagram.legend") }}
    </p>
  </section>
</template>

<style scoped>
.diagram {
  display: grid;
  gap: 10px;
  padding: 16px 18px 18px;
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
}
.bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.bar h2 {
  margin: 0;
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--s-text-secondary);
}
.tools { display: flex; align-items: center; gap: 6px; }
.zoom { min-width: 44px; text-align: center; font-variant-numeric: tabular-nums; }
.ctl {
  display: grid;
  place-items: center;
  min-width: 26px;
  height: 26px;
  padding: 0 8px;
  background: var(--s-bg-surface-alt);
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius);
  color: var(--s-text);
  font: inherit;
  font-size: 13px;
  cursor: pointer;
}
.ctl:hover { border-color: var(--s-accent); color: var(--s-accent); }
.ctl.wide { font-size: 12px; }
.canvas-wrap { position: relative; }
canvas {
  display: block;
  width: 100%;
  height: clamp(340px, 54vh, 640px);
  background: var(--s-bg);
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius-lg);
  touch-action: none;
}
.empty { position: absolute; inset: 0; display: grid; place-items: center; margin: 0; pointer-events: none; }
.empty :deep(a) { color: var(--s-accent); pointer-events: auto; }
.legend { margin: 0; line-height: 1.5; }
.small { font-size: 12px; }
.muted { color: var(--s-text-secondary); }
</style>
