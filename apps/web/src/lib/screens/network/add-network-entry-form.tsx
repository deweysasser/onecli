"use client";

import { useId, useState } from "react";
import { Plus } from "lucide-react";
import { Button } from "@onecli/ui/components/button";
import { Input } from "@onecli/ui/components/input";
import { Label } from "@onecli/ui/components/label";
import { RadioGroup, RadioGroupItem } from "@onecli/ui/components/radio-group";
import { useAddNetworkEntry } from "@/hooks/use-v2-network";
import { RequestIdLine } from "@/lib/components/request-id-line";
import {
  NETWORK_NOTE_MAX,
  type NetworkAction,
  type NetworkLevel,
} from "@/lib/api/v2-network";
import {
  ACTION_LABEL,
  PATTERN_HINT,
  networkWriteProblem,
  type NetworkWriteProblem,
} from "./network-words";

const ACTIONS: readonly NetworkAction[] = ["allow", "remove"];

export interface AddNetworkEntryFormProps {
  level: NetworkLevel;
}

/**
 * One more site entry for a level: the pattern, Allow or Remove, and an
 * optional note. A pattern the API refuses (422) or already lists (409)
 * shows the API's own words under the field.
 */
export const AddNetworkEntryForm = ({ level }: AddNetworkEntryFormProps) => {
  const id = useId();
  const add = useAddNetworkEntry(level);
  const [pattern, setPattern] = useState("");
  const [action, setAction] = useState<NetworkAction>("allow");
  const [note, setNote] = useState("");
  const [problem, setProblem] = useState<NetworkWriteProblem | null>(null);
  const ready = pattern.trim().length > 0;

  const submit = () => {
    setProblem(null);
    const trimmedNote = note.trim();
    add.mutate(
      {
        pattern: pattern.trim(),
        action,
        ...(trimmedNote ? { note: trimmedNote } : {}),
      },
      {
        onSuccess: () => {
          setPattern("");
          setNote("");
        },
        onError: (error) => setProblem(networkWriteProblem(error)),
      },
    );
  };

  return (
    <form
      noValidate
      aria-label="Add a site"
      className="bg-card flex flex-col gap-4 rounded-lg border p-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (!add.isPending && ready) submit();
      }}
    >
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
        <div className="flex flex-1 flex-col gap-2">
          <Label htmlFor={`${id}-pattern`}>Site</Label>
          <Input
            id={`${id}-pattern`}
            value={pattern}
            onChange={(event) => setPattern(event.target.value)}
            placeholder="*.ubuntu.com"
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            aria-invalid={problem ? true : undefined}
            aria-describedby={`${id}-hint`}
          />
          <p id={`${id}-hint`} className="text-muted-foreground text-xs">
            {PATTERN_HINT}
          </p>
        </div>
        <div className="flex flex-col gap-2">
          <span id={`${id}-action`} className="text-sm font-medium">
            Does
          </span>
          <RadioGroup
            value={action}
            onValueChange={(next) => {
              const picked = ACTIONS.find((value) => value === next);
              if (picked) setAction(picked);
            }}
            aria-labelledby={`${id}-action`}
            className="flex h-9 items-center gap-4"
          >
            {ACTIONS.map((value) => (
              <div key={value} className="flex items-center gap-2">
                <RadioGroupItem id={`${id}-${value}`} value={value} />
                <Label htmlFor={`${id}-${value}`} className="font-normal">
                  {ACTION_LABEL[value]}
                </Label>
              </div>
            ))}
          </RadioGroup>
        </div>
        <div className="flex flex-1 flex-col gap-2">
          <Label htmlFor={`${id}-note`}>
            Note{" "}
            <span className="text-muted-foreground font-normal">
              (optional)
            </span>
          </Label>
          <Input
            id={`${id}-note`}
            value={note}
            maxLength={NETWORK_NOTE_MAX}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Why it is here"
            autoComplete="off"
          />
        </div>
      </div>

      {problem ? (
        <p role="alert" className="text-destructive text-sm">
          {problem.message}
          <RequestIdLine requestId={problem.requestId} />
        </p>
      ) : null}

      <div className="flex justify-end">
        <Button
          type="submit"
          variant="outline"
          loading={add.isPending}
          disabled={!ready}
        >
          {add.isPending ? null : <Plus aria-hidden="true" />}
          {add.isPending ? "Adding…" : "Add site"}
        </Button>
      </div>
    </form>
  );
};
