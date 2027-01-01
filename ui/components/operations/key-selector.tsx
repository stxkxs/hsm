"use client";

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Label } from "@/components/ui/label";
import { useKeys } from "@/hooks/use-keys";
import { algorithmDisplayName, truncateMiddle } from "@/lib/utils";

interface KeySelectorProps {
  value: string;
  onChange: (value: string) => void;
  filterType?: "signing" | "encryption" | "all";
  label?: string;
}

const signingAlgorithms = ["ED25519", "ECDSA_P256", "ECDSA_P384", "RSA2048", "RSA3072", "RSA4096"];
const encryptionAlgorithms = ["AES128", "AES256"];

export function KeySelector({
  value,
  onChange,
  filterType = "all",
  label = "Select Key",
}: KeySelectorProps) {
  const { keys: allKeys, isLoading, error } = useKeys();
  const keys = allKeys.filter(
    (key) =>
      key.active &&
      (filterType !== "signing" || signingAlgorithms.includes(key.algorithm)) &&
      (filterType !== "encryption" || encryptionAlgorithms.includes(key.algorithm))
  );

  return (
    <div className="space-y-2">
      <Label>{label}</Label>
      <Select value={value} onValueChange={onChange} disabled={isLoading}>
        <SelectTrigger>
          <SelectValue placeholder={isLoading ? "Loading keys..." : "Select a key"} />
        </SelectTrigger>
        <SelectContent>
          {error ? (
            <div className="p-2 text-sm text-destructive">Can&apos;t show the keys: {error}</div>
          ) : keys.length === 0 ? (
            <div className="p-2 text-sm text-muted-foreground">
              No {filterType !== "all" ? filterType : ""} keys available
            </div>
          ) : (
            keys.map((key) => (
              <SelectItem key={key.key_id} value={key.key_id}>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs">
                    {truncateMiddle(key.key_id, 16)}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    ({algorithmDisplayName(key.algorithm)})
                  </span>
                </div>
              </SelectItem>
            ))
          )}
        </SelectContent>
      </Select>
    </div>
  );
}
