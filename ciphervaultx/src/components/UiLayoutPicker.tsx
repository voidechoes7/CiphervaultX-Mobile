import * as React from "react";
import { Check, Layers } from "lucide-react";
import { UI_LAYOUT_OPTIONS, type UiLayoutId } from "@/lib/uiLayout";
import { cn } from "@/lib/utils";

interface UiLayoutPickerProps {
  value: UiLayoutId;
  onChange: (next: UiLayoutId) => void;
}

const MiniWireframe: React.FC<{ layout: UiLayoutId; active: boolean }> = ({ layout, active }) => {
  const accent = active ? "bg-primary" : "bg-primary/65";
  const bar = "bg-muted-foreground/35";

  if (layout === "classic") {
    return (
      <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-border bg-background/70 p-2">
        <div className="flex items-center justify-between">
          <span className={cn("h-2 w-10 rounded-full", accent)} />
          <span className="h-2 w-5 rounded-full bg-muted-foreground/25" />
        </div>
        <div className="grid grid-cols-3 gap-1.5">
          <div className="h-6 rounded-lg border border-border bg-card p-1" />
          <div className="h-6 rounded-lg border border-border bg-card p-1" />
          <div className="h-6 rounded-lg border border-border bg-card p-1" />
        </div>
      </div>
    );
  }

  if (layout === "vault-pro") {
    return (
      <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-border bg-background/85 p-2">
        <div className="flex items-center gap-1.5">
          <span className="h-2.5 flex-1 rounded-md bg-muted" />
          <span className={cn("h-2.5 w-7 rounded-md", accent)} />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between rounded-md border border-border bg-card px-1.5 py-1">
            <span className={cn("h-1.5 w-12 rounded", bar)} />
            <span className={cn("h-2 w-6 rounded", accent)} />
          </div>
          <div className="flex items-center justify-between rounded-md border border-border bg-card px-1.5 py-1">
            <span className={cn("h-1.5 w-9 rounded", bar)} />
            <span className={cn("h-2 w-6 rounded", bar)} />
          </div>
        </div>
      </div>
    );
  }

  if (layout === "touch-bento") {
    return (
      <div className="grid h-15 w-full grid-cols-2 gap-1.5 rounded-xl border border-border bg-background/80 p-1.5">
        <div className="flex flex-col justify-between rounded-lg border border-primary/40 bg-primary/15 p-1.5">
          <span className={cn("h-2.5 w-2.5 rounded-md", accent)} />
          <span className={cn("h-2 w-10 rounded-full", accent)} />
        </div>
        <div className="grid grid-rows-2 gap-1">
          <div className="flex items-center gap-1 rounded-lg border border-border bg-card px-1.5">
            <span className={cn("h-2 w-2 rounded-full", accent)} />
            <span className={cn("h-1.5 w-7 rounded-full", bar)} />
          </div>
          <div className="flex items-center gap-1 rounded-lg border border-border bg-card px-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className={cn("h-1.5 w-7 rounded-full", bar)} />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-15 w-full flex-col justify-between rounded-xl border border-border bg-background/85 p-2">
      <div className="flex items-center gap-1.5">
        <span className="h-3 flex-1 rounded-xl border border-border bg-card" />
        <span className="h-3 flex-1 rounded-xl border border-border bg-card/70" />
      </div>
      <div className="mx-auto flex w-4/5 items-center justify-around rounded-full border border-border bg-card px-2 py-1">
        <span className={cn("h-2 w-4 rounded-full", accent)} />
        <span className={cn("h-1.5 w-1.5 rounded-full", bar)} />
        <span className={cn("h-1.5 w-1.5 rounded-full", bar)} />
        <span className={cn("h-1.5 w-1.5 rounded-full", bar)} />
      </div>
    </div>
  );
};

export const UiLayoutPicker: React.FC<UiLayoutPickerProps> = ({ value, onChange }) => (
  <div className="space-y-3">
    <div>
      <h2 className="flex items-center gap-2 text-base font-semibold">
        <Layers className="h-4 w-4 text-primary" />
        User Interface Layout (Synced with CipherOne v1.6.0)
      </h2>
      <p className="mt-0.5 text-xs text-muted-foreground">
        Switch the complete app structure (practical menus, big buttons, Bitwarden Pro rows, Bento
        tiles, or floating dock) without altering the original Base UI or your color themes.
      </p>
    </div>

    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      {UI_LAYOUT_OPTIONS.map((opt) => {
        const selected = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onChange(opt.id)}
            className={cn(
              "flex flex-col gap-2 rounded-2xl border p-3.5 text-left transition-all active:scale-[0.985]",
              selected
                ? "border-primary bg-primary/10 shadow-sm ring-1 ring-primary/40"
                : "border-border bg-card hover:border-primary/40 hover:bg-accent/40"
            )}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-bold">{opt.name}</span>
              <div className="flex shrink-0 items-center gap-1.5">
                <span className="rounded-full bg-muted px-2 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider text-muted-foreground">
                  {opt.badge}
                </span>
                {selected && (
                  <span className="flex h-4.5 w-4.5 items-center justify-center rounded-full bg-primary text-primary-foreground">
                    <Check className="h-3 w-3" />
                  </span>
                )}
              </div>
            </div>

            <MiniWireframe layout={opt.id} active={selected} />

            <p className="text-xs leading-snug text-muted-foreground">{opt.description}</p>

            <div className="flex flex-wrap gap-1 pt-0.5">
              {opt.highlights.map((chip) => (
                <span
                  key={chip}
                  className="rounded-md border border-border bg-background/60 px-1.5 py-0.5 text-[10px] font-semibold text-muted-foreground"
                >
                  {chip}
                </span>
              ))}
            </div>
          </button>
        );
      })}
    </div>
  </div>
);
