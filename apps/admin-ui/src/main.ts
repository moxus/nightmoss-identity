import { mount } from "svelte";
import App from "./App.svelte";
import { guardUnsavedInput } from "./unsaved";
import "./styles.css";

guardUnsavedInput();

mount(App, { target: document.getElementById("app")! });
