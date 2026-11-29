package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import banger.mcp.BangerMcp;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.ghidra.ProgramResolver;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.VtSessions;
import ghidra.base.project.GhidraProject;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/**
 * In the GUI the server outlives a project switch. Two projects hold a program and a session
 * at the same paths here, so a lookup that consults a stale cache returns the wrong one.
 */
class ProjectSwitchIT {

	/** A GUI-like environment whose active project can change underneath the server. */
	private static final class SwitchingEnv implements GhidraEnv {
		volatile Project project;

		@Override
		public Project project() {
			return project;
		}

		@Override
		public List<Program> openPrograms() {
			return List.of(); // nothing open in tools: everything goes through the resolver
		}
	}

	private static GhidraProject a;
	private static GhidraProject b;

	private SwitchingEnv env;
	private GhidraContext ctx;
	private ToolRegistry registry;

	@BeforeAll
	static void createProjects() throws Exception {
		GhidraFixture.Flavor flavor = GhidraFixture.Flavor.MSVC.available()
				? GhidraFixture.Flavor.MSVC
				: GhidraFixture.Flavor.DWARF;
		assumeTrue(flavor.available(), "no fixture built: see test-fixtures/symbols");
		GhidraFixture.get(); // starts Ghidra
		Path dir = Files.createDirectories(Path.of("build", "it-ghidra", "projects"))
				.toAbsolutePath();
		long pid = ProcessHandle.current().pid();
		a = GhidraProject.createProject(dir.toString(), "switch_a_" + pid, true);
		b = GhidraProject.createProject(dir.toString(), "switch_b_" + pid, true);
		for (GhidraProject gp : List.of(a, b)) {
			importAs(gp, flavor.file(flavor.v1), "same.exe");
			importAs(gp, flavor.file(flavor.v2), "other.exe");
		}
	}

	@SuppressWarnings("removal") // importProgram(File): ProgramLoader is the replacement, more ceremony for a test
	private static void importAs(GhidraProject gp, File file, String name) throws Exception {
		Program p = gp.importProgram(file);
		gp.saveAs(p, "/", name, true);
		gp.close(p);
	}

	@AfterAll
	static void closeProjects() {
		if (a != null) {
			a.close();
		}
		if (b != null) {
			b.close();
		}
	}

	@BeforeEach
	void newServer() {
		env = new SwitchingEnv();
		env.project = a.getProject();
		ctx = new GhidraContext(env);
		registry = BangerMcp.tools(ctx);
	}

	@AfterEach
	void stopServer() {
		ctx.close();
	}

	private ToolResult call(String tool, Map<String, Object> args) {
		return registry.invoke(registry.find(tool), args);
	}

	private VtSessions sessions() {
		return ctx.service(VtSessions.class, () -> new VtSessions(ctx));
	}

	@Test
	void programLookupsFollowTheActiveProject() {
		Program inA = ctx.programs().resolve("/same.exe");
		assertTrue(ProgramResolver.belongsTo(inA.getDomainFile(), a.getProject()));

		env.project = b.getProject();
		Program inB = ctx.programs().resolve("/same.exe");
		assertNotSame(inA, inB, "the same path in the new project is a different program");
		assertTrue(ProgramResolver.belongsTo(inB.getDomainFile(), b.getProject()));
		assertTrue(inA.isClosed(), "the previous project's program is released");
		assertEquals(List.of(inB), ctx.programs().openPrograms());
		assertSame(inB, ctx.programs().resolve(null), "the default is the new project's program");
	}

	@Test
	void sessionLookupsFollowTheActiveProject() {
		ToolResult created = call("vt_create_session",
			Map.of("source", "same.exe", "destination", "other.exe", "name", "s"));
		assertFalse(created.isError(), created.text());
		VTSessionDB inA = sessions().resolve("s");

		env.project = b.getProject();
		ToolResult byName = call("vt_session_info", Map.of("session", "s"));
		assertTrue(byName.isError() && byName.text().contains("No version tracking session 's'"),
			"project B has no session 's'; got " + byName.text());
		ToolResult byDefault = call("vt_session_info", Map.of());
		assertTrue(byDefault.isError() && byDefault.text().contains("No version tracking session"),
			byDefault.text());
		assertTrue(inA.isClosed(), "the previous project's session is released");
	}

	@Test
	void aFileOfAnotherProjectIsRefused() {
		Program inA = ctx.programs().resolve("/same.exe");
		env.project = b.getProject();
		ToolException e =
			assertThrows(ToolException.class, () -> ctx.programs().open(inA.getDomainFile()));
		assertTrue(e.getMessage().contains("not in the active project"), e.getMessage());
	}

	@Test
	void closingAProjectReleasesItsObjectsRightAway() {
		ToolResult created = call("vt_create_session",
			Map.of("source", "same.exe", "destination", "other.exe", "name", "s2"));
		assertFalse(created.isError(), created.text());
		VTSessionDB session = sessions().resolve("s2");
		Program source = ctx.programs().resolve("/same.exe");

		ctx.projectClosed(a.getProject()); // no lookup afterwards
		assertTrue(session.isClosed());
		assertTrue(source.isClosed());
	}
}
