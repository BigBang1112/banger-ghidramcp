package banger.mcp.vt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class NameNormalizerTest {

	private final NameNormalizer n = NameNormalizer.get();

	private void same(String a, String b) {
		assertEquals(n.normalize(a), n.normalize(b), a + " vs " + b);
	}

	@Test
	void msvcHashesAndOrdinals() {
		same("?hidden_helper@?A0x6c1f5b3e@fixture@@YAHH@Z",
			"?hidden_helper@?A0x0badf00d@fixture@@YAHH@Z");
		same("fixture::apply_twice::__l2::<lambda_0499449c8a01e0e48341966fae0ed695>",
			"fixture::apply_twice::__l3::<lambda_ffffffffffffffffffffffffffffffff>");
		same("UnDecorator::getDecoratedName::`2'", "UnDecorator::getDecoratedName::`5'");
		same("f::<lambda_1>", "f::<lambda_7>");
	}

	@Test
	void itaniumOrdinalsAndClones() {
		same("ns::f()::{lambda(int)#1}", "ns::f()::{lambda(int)#3}");
		same("parse.constprop.0", "parse.constprop.2");
		same("foo::$_3", "foo::$_9");
		same("_GLOBAL__N_1::helper", "_GLOBAL__N_2::helper");
	}

	@Test
	void ghidraDwarfAnonymousNames() {
		same("anon_unknown.dwarf_5fef::itanium_demangle::PointerType::hasRHSComponentSlow",
			"anon_unknown.dwarf_606c::itanium_demangle::PointerType::hasRHSComponentSlow");
		same("anon_struct.dwarf_1a2b", "anon_struct.dwarf_ffff");
		same("fixture::anon_unknown_8::hidden_helper", "fixture::anon_unknown_9::hidden_helper");
	}

	@Test
	void realDifferencesSurvive() {
		assertFalse(n.normalize("fixture::checksum").equals(n.normalize("fixture::crc")));
		assertFalse(n.normalize("{lambda(int)#1}").equals(n.normalize("{lambda(char)#1}")));
		assertEquals("fixture::checksum", n.normalize("fixture::checksum"));
	}

	@Test
	void defaultsAreNotEvidence() {
		assertTrue(n.isIgnored("FUN_140001000"));
		assertTrue(n.isIgnored("DAT_1400051b0"));
		assertTrue(n.isIgnored(".text$mn"));
		assertTrue(n.isIgnored("s_parse_packet:_bad_magic_1400032d8"));
		assertFalse(n.isIgnored("checksum"));
		assertFalse(n.isIgnored("_main"));
	}

	@Test
	void mangledDetection() {
		assertTrue(NameNormalizer.isMangled("?scale@fixture@@YAHH@Z"));
		assertTrue(NameNormalizer.isMangled("_ZN7fixture5scaleEi"));
		assertFalse(NameNormalizer.isMangled("??_C@_0N@PLAAFCFN@checksum?$DN?$CFd?6@")); // string literal
		assertFalse(NameNormalizer.isMangled("fixture::scale"));
	}
}
