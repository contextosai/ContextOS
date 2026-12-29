/** Which of `paths` the page at `pathname` belongs to: the longest one that leads to it.
 *  `/endpoints/findings/f1` belongs to `/endpoints/findings`, and a device to `/endpoints`. */
export function sectionOf(pathname: string, paths: string[]): string | undefined {
  return paths
    .filter((p) => pathname === p || (p !== "/" && pathname.startsWith(p + "/")))
    .sort((a, b) => b.length - a.length)[0];
}
