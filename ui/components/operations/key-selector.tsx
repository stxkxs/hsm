"use client";

import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Label } from "@/components/ui/label";
import { useKeys } from "@/hooks/use-keys";
import type { Key } from "@/lib/types";
import { algorithmDisplayName, searchKeys, truncateMiddle } from "@/lib/utils";

interface KeySelectorProps {
  value: string;
  onChange: (value: string) => void;
  filterType?: "signing" | "encryption" | "all";
  /** Also offer the keys that can't sign any more, such as the old one after a rotation */
  includeInactive?: boolean;
  label?: string;
}

const signingAlgorithms = ["ED25519", "ECDSA_P256", "ECDSA_P384", "RSA2048", "RSA3072", "RSA4096"];
const encryptionAlgorithms = ["AES128", "AES256"];

/** With thousands of options, the page hangs for seconds. */
const MAX_OPTIONS = 100;

const describeKey = (key: Key) => (
  <div className="flex items-center gap-2">
    <span className="font-mono text-xs">{truncateMiddle(key.key_id, 20)}</span>
    <span className="text-xs text-muted-foreground">({algorithmDisplayName(key.algorithm)})</span>
    {!key.active && <Badge variant="secondary">Inactive</Badge>}
  </div>
);

export function KeySelector({
  value,
  onChange,
  filterType = "all",
  includeInactive = false,
  label = "Select Key",
}: KeySelectorProps) {
  const [search, setSearch] = useState("");
  const { keys: allKeys, isLoading, error } = useKeys();
  const keys = allKeys.filter(
    (key) =>
      (key.active || includeInactive) &&
      (filterType !== "signing" || signingAlgorithms.includes(key.algorithm)) &&
      (filterType !== "encryption" || encryptionAlgorithms.includes(key.algorithm))
  );
  const found = searchKeys(keys, search);
  const chosen = keys.find((key) => key.key_id === value);

  return (
    <div className="space-y-2">
      <Label>{label}</Label>
      {keys.length > MAX_OPTIONS && (
        <Input
          placeholder="Search keys..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      )}
      <Select value={value} onValueChange={onChange} disabled={isLoading}>
        <SelectTrigger>
          {/* It stays visible if the search doesn't find it. */}
          <SelectValue placeholder={isLoading ? "Loading keys..." : "Select a key"}>
            {chosen && describeKey(chosen)}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {error ? (
            <div className="p-2 text-sm text-destructive">Can&apos;t show the keys: {error}</div>
          ) : keys.length === 0 ? (
            <div className="p-2 text-sm text-muted-foreground">
              No {filterType !== "all" ? filterType : ""} keys available
            </div>
          ) : found.length === 0 ? (
            <div className="p-2 text-sm text-muted-foreground">No keys found</div>
          ) : (
            <>
              {found.slice(0, MAX_OPTIONS).map((key) => (
                <SelectItem key={key.key_id} value={key.key_id}>
                  {describeKey(key)}
                </SelectItem>
              ))}
              {found.length > MAX_OPTIONS && (
                <div className="p-2 text-xs text-muted-foreground">
                  {MAX_OPTIONS} of {found.length} keys. Search for the others.
                </div>
              )}
            </>
          )}
        </SelectContent>
      </Select>
    </div>
  );
}
