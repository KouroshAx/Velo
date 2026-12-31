import React, { useEffect, useRef, useState } from "react";
import { getThemeMeta } from "../themes";
import { ThemeId } from "../types";

interface TrafficChartProps {
  theme: ThemeId;
  downSeries: number[]; // MB/s
  upSeries: number[]; // MB/s
  totalDownBytes: number;
  totalUpBytes: number;
  compact?: boolean;
}

export function formatSpeed(mbps: number): string {
  if (mbps <= 0.001) return "0 KB/s";
  if (mbps < 1) return `${Math.round(mbps * 1024)} KB/s`;
  return `${mbps.toFixed(1)} MB/s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(0)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export const TrafficChart: React.FC<TrafficChartProps> = ({
  theme,
  downSeries,
  upSeries,
  totalDownBytes,
  totalUpBytes,
  compact = true,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [timeframe, setTimeframe] = useState<"1m" | "5m">("1m");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [tipX, setTipX] = useState(12);

  const curDown = downSeries[downSeries.length - 1] ?? 0;
  const curUp = upSeries[upSeries.length - 1] ?? 0;
  const peakDown = Math.max(0, ...downSeries);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.scale(dpr, dpr);

    const W = rect.width;
    const H = rect.height;
    const padL = 6;
    const padR = 46;
    const padT = 12;
    const padB = 22;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const th = getThemeMeta(theme);
    const gridColor = th.light ? "rgba(15,23,42,0.08)" : "rgba(255,255,255,0.075)";
    const labelColor = th.light ? "#64748b" : "#7c879e";
    const maxRaw = Math.max(...downSeries, ...upSeries, 0.5);
    const maxVal = maxRaw < 2 ? 2 : Math.ceil(maxRaw / 2) * 2 + 1;

    ctx.clearRect(0, 0, W, H);
    ctx.font = '12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    [0, maxVal / 2, maxVal].forEach((val, idx) => {
      const y = padT + plotH - (val / maxVal) * plotH;
      ctx.save();
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      if (idx > 0) ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + plotW, y);
      ctx.stroke();
      ctx.restore();

      ctx.fillStyle = labelColor;
      const lbl = val === 0 ? "0" : val < 1 ? `${Math.round(val * 1024)}K` : `${Math.round(val)}M`;
      ctx.fillText(lbl, W - 2, y);
    });

    ctx.textBaseline = "bottom";
    ctx.fillStyle = labelColor;
    ctx.textAlign = "left";
    ctx.fillText(timeframe === "1m" ? "-60s" : "-5m", padL, H - 2);
    ctx.textAlign = "center";
    ctx.fillText(timeframe === "1m" ? "-30s" : "-2.5m", padL + plotW / 2, H - 2);
    ctx.textAlign = "right";
    ctx.fillText("Now", padL + plotW, H - 2);

    const toXY = (series: number[]) =>
      series.map((v, i) => ({
        x: padL + (i / Math.max(1, series.length - 1)) * plotW,
        y: padT + plotH - (v / maxVal) * plotH,
      }));

    const traceSmooth = (pts: { x: number; y: number }[]) => {
      if (!pts.length) return;
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 0; i < pts.length - 1; i++) {
        const p0 = pts[Math.max(0, i - 1)];
        const p1 = pts[i];
        const p2 = pts[i + 1];
        const p3 = pts[Math.min(pts.length - 1, i + 2)];
        ctx.bezierCurveTo(
          p1.x + (p2.x - p0.x) / 6,
          p1.y + (p2.y - p0.y) / 6,
          p2.x - (p3.x - p1.x) / 6,
          p2.y - (p3.y - p1.y) / 6,
          p2.x,
          p2.y
        );
      }
    };

    const drawSeries = (series: number[], stroke: string, fillTop: string, lw: number) => {
      const pts = toXY(series);
      if (pts.length < 2) return;

      traceSmooth(pts);
      ctx.lineTo(pts[pts.length - 1].x, padT + plotH);
      ctx.lineTo(pts[0].x, padT + plotH);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = grad;
      ctx.fill();

      traceSmooth(pts);
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lw;
      ctx.lineJoin = "round";
      ctx.stroke();

      const last = pts[pts.length - 1];
      ctx.beginPath();
      ctx.arc(last.x, last.y, 5.5, 0, Math.PI * 2);
      ctx.fillStyle = fillTop;
      ctx.fill();

      ctx.beginPath();
      ctx.arc(last.x, last.y, 2.8, 0, Math.PI * 2);
      ctx.fillStyle = stroke;
      ctx.fill();
    };

    drawSeries(upSeries, th.upload, th.upFill, 1.75);
    drawSeries(downSeries, th.accent, th.downFill, 2.25);

    if (hoverIdx !== null && hoverIdx >= 0 && hoverIdx < downSeries.length) {
      const x = padL + (hoverIdx / Math.max(1, downSeries.length - 1)) * plotW;
      const yD = padT + plotH - (downSeries[hoverIdx] / maxVal) * plotH;
      const yU = padT + plotH - (upSeries[hoverIdx] / maxVal) * plotH;

      ctx.save();
      ctx.strokeStyle = th.light ? "rgba(15,23,42,0.22)" : "rgba(255,255,255,0.22)";
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
      ctx.restore();

      [
        { y: yD, c: th.accent },
        { y: yU, c: th.upload },
      ].forEach((pt) => {
        ctx.beginPath();
        ctx.arc(x, pt.y, 4, 0, Math.PI * 2);
        ctx.fillStyle = th.bg;
        ctx.fill();
        ctx.lineWidth = 2;
        ctx.strokeStyle = pt.c;
        ctx.stroke();
      });
    }
  }, [theme, downSeries, upSeries, timeframe, hoverIdx, compact]);

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const padL = 6;
    const padR = 46;
    const plotW = rect.width - padL - padR;
    const relX = Math.max(0, Math.min(plotW, e.clientX - rect.left - padL));
    const idx = Math.round((relX / plotW) * (downSeries.length - 1));
    setHoverIdx(idx);
    setTipX(Math.min(rect.width - 176, Math.max(8, relX - 70)));
  };

  const secAgo =
    hoverIdx !== null
      ? Math.round(
          ((downSeries.length - 1 - hoverIdx) / Math.max(1, downSeries.length - 1)) *
            (timeframe === "1m" ? 60 : 300)
        )
      : 0;

  return (
    <div className="v-card rounded-[22px] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4">
          <div>
            <div className="flex items-center gap-1.5 text-xs v-muted">
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--v-accent)" }} />
              Download
            </div>
            <div className="text-sm font-semibold font-mono tabular-nums mt-0.5">
              {formatSpeed(curDown)}
            </div>
          </div>
          <div className="h-7 w-px" style={{ background: "var(--v-hairline-strong)" }} />
          <div>
            <div className="flex items-center gap-1.5 text-xs v-muted">
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--v-upload)" }} />
              Upload
            </div>
            <div className="text-sm font-semibold font-mono tabular-nums mt-0.5">
              {formatSpeed(curUp)}
            </div>
          </div>
        </div>

        <div className="inline-flex p-0.5 rounded-xl v-pill text-xs">
          {(["1m", "5m"] as const).map((tf) => (
            <button
              key={tf}
              onClick={() => setTimeframe(tf)}
              className="px-2.5 py-1 rounded-lg font-medium transition cursor-pointer"
              style={
                timeframe === tf
                  ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
                  : { color: "var(--v-text-2)" }
              }
            >
              {tf}
            </button>
          ))}
        </div>
      </div>

      <div className="relative w-full" style={{ height: compact ? "162px" : "188px" }}>
        <canvas
          ref={canvasRef}
          onMouseMove={handleMouseMove}
          onMouseLeave={() => setHoverIdx(null)}
          className="w-full h-full block cursor-crosshair"
        />
        {hoverIdx !== null && (
          <div
            className="pointer-events-none absolute top-1.5 px-2.5 py-1.5 rounded-xl text-xs shadow-lg font-mono tabular-nums flex items-center gap-2.5"
            style={{
              left: `${tipX}px`,
              background: "var(--v-elev-2)",
              border: "1px solid var(--v-hairline-strong)",
              color: "var(--v-text)",
            }}
          >
            <span style={{ color: "var(--v-accent)" }}>↓ {formatSpeed(downSeries[hoverIdx])}</span>
            <span style={{ color: "var(--v-upload)" }}>↑ {formatSpeed(upSeries[hoverIdx])}</span>
            <span className="v-subtle">{secAgo === 0 ? "Now" : `-${secAgo}s`}</span>
          </div>
        )}
      </div>

      <div className="flex items-center justify-between pt-2 border-t v-hairline text-xs v-muted font-mono tabular-nums">
        <span>Peak {formatSpeed(peakDown)}</span>
        <span>
          Session ↓ {formatBytes(totalDownBytes)} · ↑ {formatBytes(totalUpBytes)}
        </span>
      </div>
    </div>
  );
};
