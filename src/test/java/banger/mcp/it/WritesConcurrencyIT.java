package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.ToolException;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;

/**
 * Concurrent writes to one program. Ghidra joins overlapping transactions on a domain object, so
 * without coordination these would commit or roll back together and merge their undo steps.
 */
class WritesConcurrencyIT {

	/** How long to watch a writer that should be blocked, to see that it stays blocked. */
	private static final long BLOCKED_MILLIS = 300;

	private static Program p;
	private static Program dst;
	private static Address a1;
	private static Address a2;

	@BeforeAll
	static void setUp() throws Exception {
		GhidraFixture.Flavor flavor = GhidraFixture.Flavor.MSVC.available()
				? GhidraFixture.Flavor.MSVC
				: GhidraFixture.Flavor.DWARF;
		assumeTrue(flavor.available(), "no fixture built: see test-fixtures/symbols");
		GhidraFixture.Session pair = GhidraFixture.get().pair("writes", flavor);
		p = pair.program;
		dst = pair.context.env().openPrograms().get(1);
		FunctionIterator functions = p.getFunctionManager().getFunctions(true);
		a1 = functions.next().getEntryPoint();
		a2 = functions.next().getEntryPoint();
	}

	@AfterEach
	void clearComments() {
		System.clearProperty(Writes.WAIT_PROPERTY);
		Writes.run(p, "test cleanup", () -> {
			p.getListing().setComment(a1, CommentType.EOL, null);
			p.getListing().setComment(a2, CommentType.EOL, null);
			return null;
		});
	}

	private static String eol(Program prog, Address a) {
		return prog.getListing().getComment(CommentType.EOL, a);
	}

	private static Void comment(Program prog, Address a, String text) {
		prog.getListing().setComment(a, CommentType.EOL, text);
		return null;
	}

	private static void await(CountDownLatch latch) {
		try {
			assertTrue(latch.await(30, TimeUnit.SECONDS), "timed out");
		}
		catch (InterruptedException e) {
			throw new AssertionError(e);
		}
	}

	/** Waits until {@code writer} is inside its body; fails with its error if it died first. */
	private static void awaitInside(CountDownLatch inside, CompletableFuture<?> writer) {
		long end = System.currentTimeMillis() + 30_000;
		try {
			while (!inside.await(20, TimeUnit.MILLISECONDS)) {
				if (writer.isDone()) {
					writer.join(); // throws its failure
					throw new AssertionError("writer finished without entering its body");
				}
				assertTrue(System.currentTimeMillis() < end, "timed out");
			}
		}
		catch (InterruptedException e) {
			throw new AssertionError(e);
		}
	}

	private static Throwable failureOf(CompletableFuture<?> f) throws Exception {
		ExecutionException e =
			assertThrows(ExecutionException.class, () -> f.get(30, TimeUnit.SECONDS));
		return e.getCause();
	}

	@Test
	void aRunningJobKeepsItsProgramBetweenSteps() throws Exception {
		try (Jobs jobs = new Jobs()) {
			CountDownLatch stepDone = new CountDownLatch(1);
			CountDownLatch next = new CountDownLatch(1);
			Jobs.Job job = jobs.submit("test job", monitor -> {
				Writes.run(p, "step 1", () -> comment(p, a1, "step 1"));
				stepDone.countDown();
				await(next);
				Writes.run(p, "step 2", () -> comment(p, a1, "step 2"));
				return null;
			});
			await(stepDone);

			// Between the job's steps nothing is locked, but the program is still the job's:
			// another writer is refused at once, told which job to wait for.
			long t = System.currentTimeMillis();
			ToolException e = assertThrows(ToolException.class,
				() -> Writes.run(p, "other", () -> comment(p, a2, "other")));
			assertTrue(System.currentTimeMillis() - t < 5_000, "refused without waiting");
			assertTrue(e.getMessage().contains(job.id()), e.getMessage());
			assertTrue(e.getMessage().contains("job_status"), e.getMessage());
			assertNull(eol(p, a2));

			var status = job.describe();
			assertEquals("running", status.get("state"), status.toString());
			assertTrue(status.containsKey("seconds_since_activity"), status.toString());

			next.countDown();
			assertEquals(Jobs.State.DONE, jobs.await(job.id(), 25).state());
			assertEquals("step 2", eol(p, a1));

			// Once the job is done, the program is free again.
			Writes.run(p, "after", () -> comment(p, a2, "after"));
			assertEquals("after", eol(p, a2));
		}
	}

	@Test
	void aFailedWriteDoesNotRollBackAConcurrentOne() throws Exception {
		CountDownLatch inA = new CountDownLatch(1);
		CountDownLatch releaseA = new CountDownLatch(1);
		CompletableFuture<Void> a = CompletableFuture.runAsync(() -> Writes.run(p, "a", () -> {
			comment(p, a1, "from a");
			inA.countDown();
			await(releaseA);
			throw new IllegalStateException("boom");
		}));
		awaitInside(inA, a);
		CompletableFuture<Void> b =
			CompletableFuture.runAsync(() -> Writes.run(p, "b", () -> comment(p, a2, "from b")));

		Thread.sleep(BLOCKED_MILLIS);
		assertFalse(b.isDone(), "b must wait for a's transaction instead of joining it");
		releaseA.countDown();

		assertTrue(failureOf(a).getMessage().contains("boom"));
		b.get(30, TimeUnit.SECONDS);
		assertNull(eol(p, a1), "a failed, so its change is rolled back");
		assertEquals("from b", eol(p, a2), "b succeeded, so a's rollback must not take it along");
		assertEquals("MCP: b", p.getUndoName(), "b is its own undo step");
	}

	@Test
	void twoSuccessfulWritesAreSeparateUndoSteps() throws Exception {
		CountDownLatch inA = new CountDownLatch(1);
		CountDownLatch releaseA = new CountDownLatch(1);
		CompletableFuture<Void> a = CompletableFuture.runAsync(() -> Writes.run(p, "first", () -> {
			comment(p, a1, "first");
			inA.countDown();
			await(releaseA);
			return null;
		}));
		awaitInside(inA, a);
		CompletableFuture<Void> b = CompletableFuture
				.runAsync(() -> Writes.run(p, "second", () -> comment(p, a2, "second")));
		Thread.sleep(BLOCKED_MILLIS);
		releaseA.countDown();
		a.get(30, TimeUnit.SECONDS);
		b.get(30, TimeUnit.SECONDS);

		assertEquals("MCP: second", p.getUndoName());
		p.undo();
		assertNull(eol(p, a2));
		assertEquals("first", eol(p, a1), "undoing the second write keeps the first");
		assertEquals("MCP: first", p.getUndoName());
	}

	@Test
	void aTransactionOpenedOutsideMcpIsWaitedForNotJoined() throws Exception {
		int ui = p.startTransaction("UI edit");
		CompletableFuture<Void> b;
		try {
			comment(p, a1, "from the UI");
			b = CompletableFuture
					.runAsync(() -> Writes.run(p, "after ui", () -> comment(p, a2, "from mcp")));
			Thread.sleep(BLOCKED_MILLIS);
			assertFalse(b.isDone(), "the MCP write must not join the UI's transaction");
		}
		finally {
			p.endTransaction(ui, false); // the user cancels their edit
		}
		b.get(30, TimeUnit.SECONDS);
		assertNull(eol(p, a1));
		assertEquals("from mcp", eol(p, a2), "cancelling the UI edit must not undo the MCP write");
		assertEquals("MCP: after ui", p.getUndoName());
	}

	@Test
	void aBusyProgramFailsWithAClearErrorAfterTheWait() {
		System.setProperty(Writes.WAIT_PROPERTY, "200");
		int ui = p.startTransaction("Held open");
		try {
			ToolException e = assertThrows(ToolException.class,
				() -> Writes.run(p, "late", () -> comment(p, a2, "late")));
			assertTrue(e.getMessage().contains("busy with 'Held open'"), e.getMessage());
		}
		finally {
			p.endTransaction(ui, true);
		}
		assertNull(eol(p, a2));
	}

	@Test
	void aWriteThatSomeoneJoinedAndAbortedReportsTheRollback() throws Exception {
		CountDownLatch inA = new CountDownLatch(1);
		CountDownLatch joined = new CountDownLatch(1);
		CompletableFuture<Void> a = CompletableFuture.runAsync(() -> Writes.run(p, "joined", () -> {
			comment(p, a1, "from mcp");
			inA.countDown();
			await(joined);
			return null;
		}));
		awaitInside(inA, a);
		int other = p.startTransaction("Joiner"); // joins the MCP transaction, as Ghidra does
		joined.countDown();
		Thread.sleep(BLOCKED_MILLIS);
		p.endTransaction(other, false);

		Throwable e = failureOf(a);
		assertTrue(e instanceof ToolException && e.getMessage().contains("rolled back"),
			String.valueOf(e));
		assertNull(eol(p, a1));
	}

	@Test
	void aVersionTrackingWriteBlocksDirectEditsToItsDestination() throws Exception {
		VTSessionDB session = new VTSessionDB("writes_session", p, dst, this);
		try {
			Function f = dst.getFunctionManager().getFunctions(true).next();
			Address d1 = f.getEntryPoint();
			Address d2 = f.getBody().getMaxAddress();
			CountDownLatch inA = new CountDownLatch(1);
			CountDownLatch releaseA = new CountDownLatch(1);
			// Markup lands in the destination inside the session's transaction.
			CompletableFuture<Void> a = CompletableFuture.runAsync(() -> Writes.run(session,
				"apply markup", () -> {
					comment(dst, d1, "markup");
					inA.countDown();
					await(releaseA);
					throw new IllegalStateException("markup failed");
				}));
			awaitInside(inA, a);
			CompletableFuture<Void> b = CompletableFuture
					.runAsync(() -> Writes.run(dst, "rename", () -> comment(dst, d2, "direct")));
			Thread.sleep(BLOCKED_MILLIS);
			assertFalse(b.isDone(), "the destination shares the session's transaction");
			releaseA.countDown();

			assertTrue(failureOf(a).getMessage().contains("markup failed"));
			b.get(30, TimeUnit.SECONDS);
			assertNull(eol(dst, d1));
			assertEquals("direct", eol(dst, d2));
			Writes.run(dst, "test cleanup", () -> comment(dst, d2, null));
		}
		finally {
			session.release(this);
		}
	}
}
