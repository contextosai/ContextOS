import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./api";

/** The query client every page reads through. */
export const queryClient = () =>
  new QueryClient({
    defaultOptions: {
      queries: {
        // By default a read waits, without an error, while the browser says it is offline.
        // Tower would then look as if nothing were wrong, so a read always runs and can fail.
        networkMode: "always",
        refetchOnReconnect: true,
        refetchOnWindowFocus: true,
        staleTime: 5_000,
        retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
      },
      // And a change fails at once instead of being sent later, when nobody expects it.
      mutations: { networkMode: "always" },
    },
  });
