"use client";

import { useState, useEffect } from "react";
import { motion } from "framer-motion";
import { RefreshCw, Download, Filter } from "lucide-react";
import { Header } from "@/components/layout/header";
import { PageContainer } from "@/components/layout/page-container";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { hsmApi } from "@/lib/api";
import { formatDate, toCsv, truncateMiddle } from "@/lib/utils";
import { AUDIT_EVENT_TYPES } from "@/lib/types";
import type { AuditEntry, AuditParams } from "@/lib/types";

const PAGE_SIZE = 50;

interface Answer {
  /** The query that this answers */
  query?: AuditParams;
  entries: AuditEntry[];
  total: number;
  error?: string;
}

const EMPTY: Answer = { entries: [], total: 0 };

export default function AuditPage() {
  const [query, setQuery] = useState<AuditParams>({ order: "desc", limit: PAGE_SIZE });
  const [answer, setAnswer] = useState(EMPTY);
  const [showFilters, setShowFilters] = useState(false);
  const { entries, total, error } = answer;
  const isLoading = answer.query !== query;

  useEffect(() => {
    let outdated = false;
    hsmApi.getAuditLog(query).then(({ data, error }) => {
      if (outdated) return;
      setAnswer((shown) => {
        if (data) return { query, entries: data.entries, total: data.total };
        // The events on the page stay, unless they don't match the filters.
        const sameFilters =
          shown.query?.event_type === query.event_type && shown.query?.actor === query.actor;
        return { ...(sameFilters ? shown : EMPTY), query, error: error?.message ?? "" };
      });
    });
    return () => {
      outdated = true;
    };
  }, [query]);

  const filter = (change: AuditParams) =>
    setQuery({ ...query, ...change, end: undefined, limit: PAGE_SIZE });

  // Events that are new since the first page would push the older ones out of the list.
  const loadMore = () =>
    setQuery({
      ...query,
      end: query.end ?? entries[0].timestamp,
      limit: entries.length + PAGE_SIZE,
    });

  const handleExport = () => {
    const csv = toCsv([
      ["Number", "Timestamp", "Type", "Operation", "Actor", "Resource", "Result", "Details"],
      ...entries.map((e) => [
        e.id,
        e.timestamp,
        e.event_type,
        e.action,
        e.actor,
        e.resource ?? "",
        e.result,
        e.details ?? "",
      ]),
    ]);

    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-log-${new Date().toISOString()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <Header
        title="Audit Log"
        description="The latest events of your namespace. Older ones are in the log files of the server."
        action={
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              icon={<Filter className="h-4 w-4" />}
              onClick={() => setShowFilters(!showFilters)}
            >
              Filters
            </Button>
            <Button
              variant="ghost"
              icon={<Download className="h-4 w-4" />}
              onClick={handleExport}
              disabled={isLoading || entries.length === 0}
              title="Save the events below as a CSV file"
            >
              Export
            </Button>
          </div>
        }
      />
      <PageContainer>
        {showFilters && (
          <Card className="mb-4">
            <CardContent className="pt-4">
              <div className="grid gap-4 md:grid-cols-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium" id="type-filter">Type</label>
                  <Select
                    value={query.event_type ?? "all"}
                    onValueChange={(v) => filter({ event_type: v === "all" ? undefined : v })}
                  >
                    <SelectTrigger aria-labelledby="type-filter">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All</SelectItem>
                      {AUDIT_EVENT_TYPES.map((type) => (
                        <SelectItem key={type} value={type}>{type}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium" htmlFor="actor-filter">Actor</label>
                  <Input
                    id="actor-filter"
                    placeholder="Exact name"
                    value={query.actor ?? ""}
                    onChange={(e) => filter({ actor: e.target.value || undefined })}
                  />
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {error !== undefined && (
          <Alert variant="destructive" className="mb-4">
            <AlertDescription>Can&apos;t show the audit log: {error}</AlertDescription>
          </Alert>
        )}

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle>Events</CardTitle>
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setQuery({ ...query, end: undefined })}
              disabled={isLoading}
            >
              <RefreshCw className={`h-4 w-4 ${isLoading ? "animate-spin" : ""}`} />
            </Button>
          </CardHeader>
          <CardContent>
            <Table
              role="region"
              aria-label="Audit log events, sorted by most recent"
            >
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Timestamp</TableHead>
                  <TableHead scope="col">Type</TableHead>
                  <TableHead scope="col">Operation</TableHead>
                  <TableHead scope="col">Actor</TableHead>
                  <TableHead scope="col">Resource</TableHead>
                  <TableHead scope="col">Result</TableHead>
                  <TableHead scope="col">Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((entry, idx) => (
                  <motion.tr
                    key={entry.id}
                    initial={{ opacity: 0, y: 4 }}
                    animate={{ opacity: 1, y: 0 }}
                    // Stagger only the first viewport's worth — long lists shouldn't pay the price.
                    transition={{
                      duration: 0.18,
                      delay: idx < 20 ? idx * 0.015 : 0,
                      ease: "easeOut",
                    }}
                    className="border-b transition-colors hover:bg-muted/50"
                  >
                    <TableCell className="text-muted-foreground whitespace-nowrap">
                      {formatDate(entry.timestamp)}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{entry.event_type}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{entry.action}</Badge>
                    </TableCell>
                    <TableCell className="max-w-48 break-words">
                      <div className="line-clamp-3" title={entry.actor}>{entry.actor}</div>
                    </TableCell>
                    <TableCell>
                      {entry.resource && (
                        <code className="text-xs font-mono" title={entry.resource}>
                          {truncateMiddle(entry.resource, 16)}
                        </code>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant={entry.result === "success" ? "success" : "destructive"}>
                        {entry.result}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-80 break-words text-xs text-muted-foreground">
                      <div className="line-clamp-3" title={entry.details}>{entry.details}</div>
                    </TableCell>
                  </motion.tr>
                ))}
              </TableBody>
            </Table>

            {!isLoading && error === undefined && total === 0 && (
              <p className="py-8 text-center text-sm text-muted-foreground">No events</p>
            )}

            {total > 0 && (
              <div className="mt-4 flex flex-col items-center gap-2">
                <p className="text-xs text-muted-foreground">
                  {entries.length} of {total} events
                </p>
                {entries.length < total && (
                  <Button
                    variant="ghost"
                    onClick={loadMore}
                    loading={isLoading}
                  >
                    Load More
                  </Button>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </PageContainer>
    </>
  );
}
