"use client";

import { useId } from "react";
import { RadioGroup, RadioGroupItem } from "@onecli/ui/components/radio-group";
import { cn } from "@onecli/ui/lib/utils";
import type { NetworkModeOption } from "./network-words";

export interface NetworkModeSelectProps<T extends string> {
  /** The group's name, for a screen reader. */
  label: string;
  options: readonly NetworkModeOption<T>[];
  value: T;
  onChange: (value: T) => void;
  /** Read-only, or a change is on its way. */
  disabled?: boolean;
}

/**
 * The mode of one level, as cards: every option shows what it does. A
 * radio group: one Tab stop, arrow keys move the choice. A pick is sent at
 * once; the caller owns the write.
 */
export const NetworkModeSelect = <T extends string>({
  label,
  options,
  value,
  onChange,
  disabled = false,
}: NetworkModeSelectProps<T>) => {
  const id = useId();
  return (
    <RadioGroup
      value={value}
      onValueChange={(next) => {
        const picked = options.find((option) => option.value === next);
        if (picked) onChange(picked.value);
      }}
      aria-label={label}
      disabled={disabled}
      className="gap-2 sm:grid-flow-col sm:auto-cols-fr"
    >
      {options.map((option) => {
        const optionId = `${id}-${option.value}`;
        const selected = option.value === value;
        return (
          <label
            key={option.value}
            htmlFor={optionId}
            className={cn(
              "flex items-start gap-3 rounded-lg border px-3 py-2.5 transition-colors",
              "has-focus-visible:border-ring has-focus-visible:ring-ring/50 has-focus-visible:ring-[3px]",
              selected ? "border-brand bg-brand/5" : "bg-card border-border",
              disabled
                ? "cursor-not-allowed opacity-80"
                : "hover:border-foreground/20 cursor-pointer",
            )}
          >
            <RadioGroupItem
              id={optionId}
              value={option.value}
              aria-labelledby={`${optionId}-title`}
              aria-describedby={`${optionId}-description`}
              className="mt-0.5"
            />
            <span className="space-y-0.5">
              <span
                id={`${optionId}-title`}
                className="block text-sm font-medium"
              >
                {option.label}
              </span>
              <span
                id={`${optionId}-description`}
                className="text-muted-foreground block text-xs leading-relaxed"
              >
                {option.description}
              </span>
            </span>
          </label>
        );
      })}
    </RadioGroup>
  );
};
