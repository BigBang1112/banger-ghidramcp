package banger.mcp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

class PageTest {

	private static final List<Integer> ITEMS = IntStream.range(0, 25).boxed().toList();

	@Test
	void pagesThroughAllItems() {
		Map<String, Object> first =
			Page.of("items", ITEMS, new ToolArgs(Map.of("limit", 10)), Map.of());
		assertEquals(25, first.get("total"));
		assertEquals(ITEMS.subList(0, 10), first.get("items"));
		assertEquals("10", first.get("next_cursor"));

		Map<String, Object> last = Page.of("items", ITEMS,
			new ToolArgs(Map.of("limit", 10, "cursor", "20")), Map.of());
		assertEquals(ITEMS.subList(20, 25), last.get("items"));
		assertNull(last.get("next_cursor"));
	}

	@Test
	void largePagesStopBeforeTheSizeBudget() {
		String big = "x".repeat(10_000);
		List<String> rows = IntStream.range(0, 100).mapToObj(i -> big).toList();
		Map<String, Object> page =
			Page.of("items", rows, new ToolArgs(Map.of("limit", 100)), Map.of());
		int n = ((List<?>) page.get("items")).size();
		assertTrue(n < 100 && n >= 5, "page of " + n);
		assertEquals(Integer.toString(n), page.get("next_cursor"));
	}

	@Test
	void rejectsGarbageCursor() {
		assertThrows(ToolException.class,
			() -> Page.of("items", ITEMS, new ToolArgs(Map.of("cursor", "abc")), Map.of()));
	}
}
