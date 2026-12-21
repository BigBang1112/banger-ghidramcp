package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.base.project.GhidraProject;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/**
 * Two builds of one binary usually share a file name in different folders. A bare name must
 * then be refused as ambiguous, also when both are open, instead of picking one of them.
 */
class ProgramNameIT {

	private static final class Env implements GhidraEnv {
		final Project project;

		Env(Project project) {
			this.project = project;
		}

		@Override
		public Project project() {
			return project;
		}

		@Override
		public List<Program> openPrograms() {
			return List.of(); // the resolver's own programs are the open ones
		}
	}

	private static GhidraProject project;

	private GhidraContext ctx;
	private ToolRegistry registry;

	@BeforeAll
	static void createProject() throws Exception {
		GhidraFixture.Flavor flavor = GhidraFixture.Flavor.MSVC.available()
				? GhidraFixture.Flavor.MSVC
				: GhidraFixture.Flavor.DWARF;
		assumeTrue(flavor.available(), "no fixture built: see test-fixtures/symbols");
		GhidraFixture.get(); // starts Ghidra
		Path dir = Files.createDirectories(Path.of("build", "it-ghidra", "projects"))
				.toAbsolutePath();
		project = GhidraProject.createProject(dir.toString(),
			"names_" + ProcessHandle.current().pid(), true);
		importAs(flavor.file(flavor.v1), "v1");
		importAs(flavor.file(flavor.v2), "v2");
	}

	@SuppressWarnings("removal") // importProgram(File): ProgramLoader is the replacement, more ceremony for a test
	private static void importAs(File file, String folder) throws Exception {
		project.getProjectData().getRootFolder().createFolder(folder);
		Program p = project.importProgram(file);
		project.saveAs(p, "/" + folder, "game.exe", true);
		project.close(p);
	}

	@AfterAll
	static void closeProject() {
		if (project != null) {
			project.close();
		}
	}

	@BeforeEach
	void newServer() {
		ctx = new GhidraContext(new Env(project.getProject()));
		registry = BangerMcp.tools(ctx);
	}

	@AfterEach
	void stopServer() {
		ctx.close();
	}

	@Test
	void aBareNameMatchingSeveralOpenProgramsIsAmbiguous() {
		Program v1 = ctx.programs().resolve("/v1/game.exe");
		Program v2 = ctx.programs().resolve("/v2/game.exe");
		assertEquals(2, ctx.programs().openPrograms().size());

		ToolException e =
			assertThrows(ToolException.class, () -> ctx.programs().resolve("game.exe"));
		assertTrue(e.getMessage().contains("matches several programs") &&
			e.getMessage().contains("/v1/game.exe") && e.getMessage().contains("/v2/game.exe"),
			e.getMessage());

		// Paths still name one program each.
		assertEquals(v1, ctx.programs().resolve("/v1/game.exe"));
		assertEquals(v2, ctx.programs().resolve("/V2/GAME.EXE"));
	}

	@Test
	void aWriteToAnAmbiguousNameChangesNothing() {
		Program v1 = ctx.programs().resolve("/v1/game.exe");
		ctx.programs().resolve("/v2/game.exe");
		long before = v1.getModificationNumber();

		ToolResult r = registry.invoke(registry.find("batch_annotate"),
			Map.of("program", "game.exe", "operations",
				List.of(Map.of("tool", "set_comment", "args",
					Map.of("target", v1.getImageBase().toString(), "comment", "x")))));
		assertTrue(r.isError() && r.text().contains("matches several programs"), r.text());
		assertEquals(before, v1.getModificationNumber());
	}

	@Test
	void aBareNameMatchingSeveralClosedProgramsIsAmbiguous() {
		ToolException e =
			assertThrows(ToolException.class, () -> ctx.programs().resolve("game.exe"));
		assertTrue(e.getMessage().contains("matches several programs"), e.getMessage());
	}
}
