package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;

/**
 * set_signature sets calling conventions, which Ghidra's signature parser cannot read: on its
 * own, "int __stdcall f(int)" fails as an unknown return type "int __stdcall".
 */
class CallingConventionIT {

	private static final String X64 = "cc_v1.exe";
	private static final String X86 = "cc_v2.exe";

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.MSVC_CROSS.available(),
			"MSVC x64 + x86 fixtures not built (build-msvc.bat)");
		s = GhidraFixture.get().pair("cc", GhidraFixture.Flavor.MSVC_CROSS);
	}

	private static JsonObject fn(String program, String target) {
		return s.json("get_function", Map.of("program", program, "target", target))
				.getAsJsonObject();
	}

	private static ToolResult set(Map<String, Object> args) {
		return s.callRaw("set_signature", args);
	}

	@Test
	void conventionAloneKeepsTheParameters() {
		JsonObject before = fn(X86, "fixture::checksum");
		ToolResult r = set(Map.of("program", X86, "target", "fixture::checksum",
			"calling_convention", "__stdcall"));
		assertTrue(!r.isError(), r.text());
		JsonObject after = fn(X86, "fixture::checksum");
		assertEquals("__stdcall", after.get("calling_convention").getAsString(), after.toString());
		assertEquals(before.getAsJsonArray("parameters").size(),
			after.getAsJsonArray("parameters").size(), after.toString());

		// Spelled without underscores, as in MSVC's /Gz documentation.
		r = set(Map.of("program", X86, "target", "fixture::checksum", "calling_convention",
			"cdecl"));
		assertTrue(!r.isError(), r.text());
		assertEquals("__cdecl",
			fn(X86, "fixture::checksum").get("calling_convention").getAsString());
	}

	@Test
	void conventionInsideThePrototype() {
		String sig = fn(X86, "fixture::parse_packet").get("signature").getAsString();
		int name = sig.lastIndexOf(' ', sig.indexOf('(')) + 1;
		String text = sig.substring(0, name) + "__fastcall " + sig.substring(name);
		ToolResult r = set(Map.of("program", X86, "target", "fixture::parse_packet",
			"signature", text));
		System.out.println("signature with convention: " + text + " -> " + r.text());
		assertTrue(!r.isError(), r.text());
		assertEquals("__fastcall",
			fn(X86, "fixture::parse_packet").get("calling_convention").getAsString());
	}

	@Test
	void unknownAndConflictingConventionsAreExplained() {
		ToolResult none = set(Map.of("program", X64, "target", "fixture::checksum",
			"calling_convention", "__madeupcall"));
		System.out.println("x64: " + none.text());
		assertTrue(none.isError() && none.text().contains("is not a calling convention") &&
			none.text().contains("__fastcall"), none.text());

		ToolResult x86 = set(Map.of("program", X86, "target", "fixture::checksum",
			"calling_convention", "__madeupcall"));
		System.out.println("x86: " + x86.text());

		// A convention-like word the program lacks fails as such, not as a bad return type.
		ToolResult pascal = set(Map.of("program", X64, "target", "fixture::checksum",
			"signature", "int __pascal checksum(void *p)"));
		String pascalError = "'__pascal' is not a calling convention of /" + X64;
		assertTrue(pascal.isError() && pascal.text().contains(pascalError), pascal.text());

		ToolResult both = set(Map.of("program", X86, "target", "fixture::checksum",
			"signature", "int __cdecl checksum(void *p)", "calling_convention", "__stdcall"));
		assertTrue(both.isError() && both.text().contains("pass only one"), both.text());

		ToolResult neither = set(Map.of("program", X86, "target", "fixture::checksum"));
		assertTrue(neither.isError(), neither.text());
	}
}
