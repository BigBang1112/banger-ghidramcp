package banger.mcp.vt;

import java.util.ArrayList;
import java.util.List;

/** Minimal unified line diff (LCS based), sized for decompiled functions. */
public final class LineDiff {

	/** Beyond this many lines per side the LCS table gets too big; fall back to a summary. */
	static final int MAX_LINES = 3000;

	private LineDiff() {
	}

	public record Result(String unified, int added, int removed, boolean identical) {}

	public static Result diff(List<String> a, List<String> b, String labelA, String labelB,
			int context) {
		if (a.equals(b)) {
			return new Result("", 0, 0, true);
		}
		if (a.size() > MAX_LINES || b.size() > MAX_LINES) {
			return new Result(
				"(functions too large to diff: " + a.size() + " vs " + b.size() + " lines)",
				b.size(), a.size(), false);
		}
		int n = a.size(), m = b.size();
		int[][] lcs = new int[n + 1][m + 1];
		for (int i = n - 1; i >= 0; i--) {
			for (int j = m - 1; j >= 0; j--) {
				lcs[i][j] = a.get(i).equals(b.get(j)) ? lcs[i + 1][j + 1] + 1
						: Math.max(lcs[i + 1][j], lcs[i][j + 1]);
			}
		}
		// Edit script: ' ' keep, '-' delete from a, '+' insert from b.
		List<char[]> ops = new ArrayList<>();
		List<String> text = new ArrayList<>();
		int i = 0, j = 0, added = 0, removed = 0;
		while (i < n || j < m) {
			if (i < n && j < m && a.get(i).equals(b.get(j))) {
				ops.add(new char[] { ' ' });
				text.add(a.get(i));
				i++;
				j++;
			}
			else if (i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1])) {
				// Removals before additions, as in conventional unified diffs.
				ops.add(new char[] { '-' });
				text.add(a.get(i++));
				removed++;
			}
			else {
				ops.add(new char[] { '+' });
				text.add(b.get(j++));
				added++;
			}
		}
		StringBuilder sb = new StringBuilder();
		sb.append("--- ").append(labelA).append('\n').append("+++ ").append(labelB).append('\n');
		int k = 0;
		while (k < ops.size()) {
			if (ops.get(k)[0] == ' ') {
				k++;
				continue;
			}
			int start = Math.max(0, k - context);
			int end = k;
			// extend the hunk while changes are within 2*context of each other
			int lastChange = k;
			while (end < ops.size()) {
				if (ops.get(end)[0] != ' ') {
					lastChange = end;
				}
				else if (end - lastChange > 2 * context) {
					break;
				}
				end++;
			}
			end = Math.min(ops.size(), lastChange + context + 1);
			int aLine = 1, bLine = 1;
			for (int x = 0; x < start; x++) {
				char c = ops.get(x)[0];
				if (c != '+') {
					aLine++;
				}
				if (c != '-') {
					bLine++;
				}
			}
			int aCount = 0, bCount = 0;
			for (int x = start; x < end; x++) {
				char c = ops.get(x)[0];
				if (c != '+') {
					aCount++;
				}
				if (c != '-') {
					bCount++;
				}
			}
			sb.append("@@ -")
					.append(aLine)
					.append(',')
					.append(aCount)
					.append(" +")
					.append(bLine)
					.append(',')
					.append(bCount)
					.append(" @@\n");
			for (int x = start; x < end; x++) {
				sb.append(ops.get(x)[0]).append(text.get(x)).append('\n');
			}
			k = end;
		}
		return new Result(sb.toString(), added, removed, false);
	}
}
