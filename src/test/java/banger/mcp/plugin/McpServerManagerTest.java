package banger.mcp.plugin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import banger.mcp.ToolProfile;
import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.plugin.ConnectionCheck.Result;
import banger.mcp.plugin.McpServerManager.ConnectionStatus;
import banger.mcp.plugin.McpServerManager.State;

class McpServerManagerTest {

	@Test
	void restartListensAgainAndAQueuedStopWins() throws Exception {
		McpServerManager manager = new McpServerManager(new FixedGhidraEnv(null, List.of()),
			Settings.DEFAULTS.withAutoStart(false).withPort(0));
		Object client = new Object();
		CountDownLatch listeningTwice = new CountDownLatch(2);
		CountDownLatch firstListener = new CountDownLatch(1);
		CountDownLatch stopped = new CountDownLatch(1);
		AtomicInteger starts = new AtomicInteger();
		Consumer<String> listener = text -> {
			State state = manager.connectionStatus().state();
			if (state == State.LISTENING) {
				starts.incrementAndGet();
				firstListener.countDown();
				listeningTwice.countDown();
			}
			if (state == State.STOPPED && starts.get() != 0) {
				stopped.countDown();
			}
		};
		manager.attach(client, listener);
		try {
			manager.start();
			assertTrue(firstListener.await(10, TimeUnit.SECONDS));
			assertNotEquals("http://127.0.0.1:0/mcp", manager.endpoint());
			ConnectionStatus initial = manager.connectionStatus();
			assertNull(initial.project());
			assertEquals(ToolProfile.CORE, initial.profile());
			assertEquals(12, initial.toolCount());
			assertEquals(Result.CONNECTED,
				manager.testConnection(initial.revision()).get(10, TimeUnit.SECONDS));

			manager.restart();
			assertTrue(listeningTwice.await(10, TimeUnit.SECONDS));
			assertNotEquals("http://127.0.0.1:0/mcp", manager.endpoint());
			assertEquals(Result.SERVER_CHANGED,
				manager.testConnection(initial.revision()).get(10, TimeUnit.SECONDS));
			assertEquals(Result.CONNECTED,
				manager.testConnection(manager.connectionStatus().revision())
						.get(10, TimeUnit.SECONDS));

			// Keep the worker from taking the earlier request until both are queued.
			synchronized (manager) {
				manager.restart();
				manager.stop();
			}
			assertTrue(stopped.await(10, TimeUnit.SECONDS));
			assertEquals(2, starts.get());
			assertEquals(State.STOPPED, manager.connectionStatus().state());
		}
		finally {
			manager.detach(client, listener);
		}
	}
}
