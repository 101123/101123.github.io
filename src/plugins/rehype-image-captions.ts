import type { Element, Root, Text } from "hast";
import type { Plugin } from "unified";
import { visit } from "unist-util-visit";

function isWhitespaceText(node: unknown): node is Text {
	return (
		typeof node === "object" &&
		node !== null &&
		"type" in node &&
		node.type === "text" &&
		"value" in node &&
		typeof node.value === "string" &&
		node.value.trim() === ""
	);
}

export const rehypeImageCaptions: Plugin<[], Root> = () => {
	return (tree) => {
		visit(tree, "element", (node: Element, index, parent) => {
			if (
				node.tagName !== "p" ||
				index === undefined ||
				!parent ||
				!("children" in parent) ||
				!Array.isArray(parent.children)
			) {
				return;
			}

			const children = node.children.filter((child) => !isWhitespaceText(child));
			if (children.length !== 1) return;
			const [image] = children;
			if (image.type !== "element" || image.tagName !== "img") return;

			const alt = typeof image.properties?.alt === "string" ? image.properties.alt.trim() : "";
			const figure: Element = {
				type: "element",
				tagName: "figure",
				properties: {},
				children: [image],
			};

			if (alt) {
				figure.children.push({
					type: "element",
					tagName: "figcaption",
					properties: {},
					children: [{ type: "text", value: alt }],
				});
			}

			parent.children[index] = figure;
		});
	};
};
