"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Shield, Eye, EyeOff, ChevronDown } from "lucide-react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useAuth } from "@/context/auth-context";
import { isDevelopment } from "@/lib/api";
import type { LoginRequest } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent } from "@/components/ui/card";

const loginSchema = z.object({
  username: z.string().min(1, "Username is required"),
  password: z.string().min(1, "Password is required"),
});

export function LoginForm() {
  const [showDevHint, setShowDevHint] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { login, sessionEnded } = useAuth();
  const router = useRouter();

  const signIn = async (credentials?: LoginRequest) => {
    setError(null);
    const result = await login(credentials);
    if (result.success) {
      router.push("/");
    } else if (!credentials && result.code === "UNAUTHORIZED") {
      setError(
        "The HSM doesn't accept your certificate. Ask its administrator whether your name is " +
          "in the list of clients. To use another certificate, close the browser first. If it " +
          "doesn't ask you then, remove the choice that it has stored."
      );
    } else {
      setError(result.error || "Login failed");
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-4">
      {/* Subtle background grid */}
      <div
        className="pointer-events-none fixed inset-0 opacity-[0.015]"
        style={{
          backgroundImage: `radial-gradient(circle at 1px 1px, currentColor 1px, transparent 0)`,
          backgroundSize: "32px 32px",
        }}
      />

      {/* Glow accent */}
      <div className="pointer-events-none fixed top-0 left-1/2 -translate-x-1/2 h-[500px] w-[800px] opacity-[0.07] blur-[120px] rounded-full bg-primary" />

      <div className="relative w-full max-w-sm">
        {/* Logo */}
        <div className="mb-8 flex flex-col items-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-primary shadow-lg shadow-primary/20">
            <Shield className="h-7 w-7 text-primary-foreground" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight">HSM Console</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Hardware Security Module
          </p>
        </div>

        <Card className="border-border/50">
          <CardContent className="space-y-4 pt-6">
            {error && (
              <div
                className="rounded-lg bg-destructive/10 border border-destructive/20 p-3 text-sm text-destructive"
                role="alert"
              >
                {error}
              </div>
            )}
            {sessionEnded && !error && (
              <div className="rounded-lg bg-muted border border-border p-3 text-sm" role="status">
                Your session has ended. Please sign in again.
              </div>
            )}
            {isDevelopment ? (
              <PasswordSignIn onSignIn={signIn} />
            ) : (
              <CertificateSignIn onSignIn={() => signIn()} />
            )}
          </CardContent>
        </Card>

        {/* Dev mode hint - collapsible */}
        {isDevelopment && (
          <div className="mt-4">
            <button
              type="button"
              onClick={() => setShowDevHint(!showDevHint)}
              className="flex w-full items-center justify-center gap-1 text-xs text-muted-foreground/60 hover:text-muted-foreground transition-colors"
            >
              Development mode
              <ChevronDown className={`h-3 w-3 transition-transform ${showDevHint ? "rotate-180" : ""}`} />
            </button>
            {showDevHint && (
              <div className="mt-2 rounded-lg border border-border/50 bg-card/50 p-3 text-xs text-muted-foreground animate-fade-in-up">
                <p>
                  Users: <code className="font-mono text-foreground/70">admin</code>, <code className="font-mono text-foreground/70">operator</code>, <code className="font-mono text-foreground/70">user</code>, <code className="font-mono text-foreground/70">auditor</code>
                </p>
                <p className="mt-0.5">
                  Password: <code className="font-mono text-foreground/70">dev</code>
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function CertificateSignIn({ onSignIn }: { onSignIn: () => void }) {
  const { isLoading } = useAuth();

  return (
    <>
      <p className="text-sm text-muted-foreground">
        The HSM knows you by the client certificate of your browser.
      </p>
      <Button variant="primary" className="w-full" loading={isLoading} onClick={onSignIn}>
        Sign in with certificate
      </Button>
    </>
  );
}

function PasswordSignIn({ onSignIn }: { onSignIn: (credentials: LoginRequest) => void }) {
  const [showPassword, setShowPassword] = useState(false);
  const { isLoading } = useAuth();

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginRequest>({
    resolver: zodResolver(loginSchema),
  });

  return (
    <form onSubmit={handleSubmit(onSignIn)} className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="username">Username</Label>
        <Input
          id="username"
          type="text"
          placeholder="Enter your username"
          autoComplete="username"
          {...register("username")}
        />
        {errors.username && (
          <p className="text-xs text-destructive">
            {errors.username.message}
          </p>
        )}
      </div>

      <div className="space-y-2">
        <Label htmlFor="password">Password</Label>
        <div className="relative">
          <Input
            id="password"
            type={showPassword ? "text" : "password"}
            placeholder="Enter your password"
            autoComplete="current-password"
            className="pr-10"
            {...register("password")}
          />
          <button
            type="button"
            onClick={() => setShowPassword(!showPassword)}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
          >
            {showPassword ? (
              <EyeOff className="h-4 w-4" />
            ) : (
              <Eye className="h-4 w-4" />
            )}
          </button>
        </div>
        {errors.password && (
          <p className="text-xs text-destructive">
            {errors.password.message}
          </p>
        )}
      </div>

      <Button
        type="submit"
        variant="primary"
        className="w-full"
        loading={isLoading}
      >
        Sign In
      </Button>
    </form>
  );
}
