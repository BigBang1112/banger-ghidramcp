package banger.mcp.ghidra;

import banger.mcp.server.ToolException;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Program;
import ghidra.util.data.DataTypeParser;
import ghidra.util.data.DataTypeParser.AllowedDataTypes;

/** Parses data type expressions such as {@code uint}, {@code Packet *} or {@code char[16]}. */
public final class Types {

	private Types() {
	}

	public static DataType parse(Program program, String text) {
		DataTypeManager dtm = program.getDataTypeManager();
		DataTypeParser parser = new DataTypeParser(dtm, dtm, null, AllowedDataTypes.ALL);
		try {
			DataType dt = parser.parse(text.trim());
			if (dt == null) {
				throw new ToolException("Unknown data type '" + text + "'.");
			}
			return dt;
		}
		catch (ToolException e) {
			throw e;
		}
		catch (Exception e) {
			throw new ToolException("Cannot parse data type '" + text + "': " + e.getMessage() +
				". Find its name with get_type, or define it with define_types in batch_annotate.");
		}
	}
}
